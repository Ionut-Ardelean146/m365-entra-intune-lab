# Microsoft 365 / Entra ID / Intune — Identity, Conditional Access & Endpoint Lab

A hands-on lab tenant built from scratch to practise enterprise **identity and access
management** and **endpoint management**: Entra ID identity administration,
attribute-driven dynamic groups, group-based licensing, least-privilege admin with a
break-glass account, a governed **Conditional Access** deployment taken through the full
report-only → enforce lifecycle, **Intune** device enrolment with the real-world
troubleshooting that came with it, a **Microsoft Sentinel** detection rule that
alerts when the break-glass account is used, a **device-compliance baseline enforced
by Conditional Access**, **location-based Conditional Access** that blocks sign-ins
from outside the UK, and **risk-based Conditional Access** driven by Entra **ID
Protection** — a sign-in-risk block plus a user-risk self-remediation policy,
**least-privilege just-in-time admin** via Entra **PIM** (eligible assignments and RBAC on a
role-assignable group), and **cross-table correlation in Microsoft Sentinel** that reconstructs an
admin's just-in-time elevation and its downstream effects from raw identity logs.

> **Scope / honesty note:** This is a personal lab in a Microsoft trial tenant for a
> fictional company ("Westbridge Consulting"). It is **not** a production environment.
> IP addresses, tenant/device identifiers and recovery keys are redacted in the
> screenshots. The point is to show the reasoning and the workflow — including the
> mistakes and how I diagnosed them — not to claim production experience.

---

## What this demonstrates

- Entra ID identity administration (users, attributes, admin roles)
- Attribute-driven **dynamic groups** (self-maintaining membership)
- **Group-based licensing** (entitlement that self-maintains off the same attribute)
- **Least-privilege** and a correctly built **break-glass** emergency-access account
- **Conditional Access**: a written policy standard, and the report-only → monitor →
  enforce rollout used in real tenants
- **Intune device enrolment** (Entra join + auto-MDM), BitLocker recovery via Entra
  key escrow, and end-to-end **enrolment troubleshooting** (event logs → root cause → fix)
- Reading **sign-in**, **audit** and **device-management** logs to verify what actually
  happened
- **Microsoft Sentinel (SIEM)** — shipping sign-in logs to a Log Analytics workspace,
  authoring a KQL detection rule, and raising an alert/incident on any break-glass account use
- **Device compliance + Conditional Access "require compliant device"** — an Intune health
  baseline enforced by a CA gate (report-only → enforce), proven end-to-end by breaking a
  device into non-compliance, watching Entra block access, then remediating
- **Location-based Conditional Access** — a named location and a CA policy that blocks
  sign-ins from outside the UK, taken report-only → enforce and proven with a VPN
- **Risk-based Conditional Access** — Entra ID Protection sign-in-risk and user-risk scoring,
  a sign-in-risk **block** (CA301) and a user-risk **self-remediation** policy (CA302), plus
  the layered automated defenses (smart lockout, Defender attack disruption) seen in testing
- **Clean re-enrolment as a standard user** — the endpoint rebuilt and joined as a departmental
  user (not the GA), including recovering from a cached-credential lockout by knowing when to rebuild
- **Least-privilege just-in-time admin (PIM + RBAC)** — Helpdesk Administrator granted to a
  role-assignable group as an *eligible* PIM assignment, activated just-in-time with MFA + justification,
  proven by a scoped reset that works on a standard user and is blocked against a Global Admin
- **Reconstructing "who did what to whom" in Sentinel** — shipping Entra **audit** logs to Log Analytics
  (and catching a silently broken forwarding pipeline), then cross-table KQL that joins an admin's actions
  to the target's blocked sign-ins and resolves object IDs to names

---

## Environment

| Component | Detail |
|---|---|
| Tenant | Westbridge Consulting (M365 trial) |
| Licensing | Microsoft Entra ID **P2** + Microsoft Intune **Plan 1** (trials), assigned via groups |
| Test endpoint | Windows 11 VM (VirtualBox) on a Linux host — Entra-joined + Intune-enrolled, owned by a standard user (`DESKTOP-PCGM7CO`, Mark Reed; re-enrolled in Section 13) |
| Admin model | `John Smith` (daily Global Admin) + `svc-ea01` (break-glass GA) |
| SIEM | Microsoft Sentinel on a Log Analytics workspace (`law-westbridge-lab`, UK South) |

---

## 1. Identity — users & departments

A small but realistic org. Every user exists to exercise a feature, not for decoration.

| User | Department | Purpose |
|---|---|---|
| John Smith | IT | Global Admin (daily admin) |
| Mark Reed | IT | Standard user — future RBAC / least-privilege target |
| Sarah Bennett | HR | Sensitive-data department |
| David Clarke | Finance | Strictest Conditional Access target |
| Emma Wilson | Sales | Mobile / compliance scenarios |
| Tom Harris | Sales | Second Sales user — proves group targeting hits many |
| **svc-ea01** | — | Break-glass emergency-access Global Admin |

The key field is the **Department** attribute — it drives dynamic group membership.

![All users](screenshots/01a-identity-all-users.png)
![Department attribute on a user](screenshots/01b-identity-user-department.png)

**Concept — three independent dials:** department membership (no power), Entra admin
role (manage the tenant), and local-device admin (manage one machine) are completely
separate. A plain member can hold Global Admin; being in a department grants no power.

---

## 2. Dynamic groups

One Security group per department, membership type **Dynamic User**, driven by the
Department attribute.

- Naming: `SG-<Dept>` → `SG-IT`, `SG-HR`, `SG-Finance`, `SG-Sales`
- Rule example: `user.department -eq "Finance"`

**Why dynamic:** a new hire with `department = Finance` auto-joins `SG-Finance` and
inherits its licences and policies with no admin action. A leaver's attribute change
auto-removes them, killing orphaned access. Dynamic groups are also **self-verifying** —
a missing member means the user's attribute is wrong, not that someone forgot to add them.

**Security control:** a dynamic group **cannot** be role-assignable. Microsoft blocks
attribute-driven rules from auto-granting admin roles.

![Groups using dynamic membership](screenshots/02a-dynamic-groups-list.png)
![Dynamic membership rule](screenshots/02b-dynamic-membership-rule.png)
![SG-IT auto-populated members](screenshots/02c-dynamic-sg-it-members.png)

---

## 3. Least-privilege & break-glass

Admin power is assigned directly to accounts, never via a dynamic group.

**Break-glass (`svc-ea01`), built to standard:**
- Cloud-only, **Global Administrator**, **no licence** (admin role ≠ licence)
- Kept on `.onmicrosoft.com` on purpose (survives a custom-domain/DNS failure)
- Non-obvious `svc-` username so it isn't an obvious target
- **Excluded from every custom Conditional Access policy** (so a broken policy can't lock
  the tenant out)
- Long password stored **offline** (not in a browser or synced manager)

> **Break-glass and MFA — updated model (important).** The old assumption that a
> break-glass account signs in with *no* MFA is now wrong. Microsoft's **mandatory
> admin-portal MFA** applies to **all** admin accounts, break-glass included, and the
> "skip for now" grace has expired. So the correct current model is: break-glass is
> excluded from the **custom** CA policies, but is still subject to Microsoft's mandatory
> admin MFA — which means it **carries a registered strong method**. The tile below
> confirms `svc-ea01` is MFA-capable with a registered method, while still holding **0
> licences** and **0 group memberships**.
>
> *Lab compromise:* its MFA method currently lives on the same phone as the daily admin.
> **Roadmap:** give break-glass a dedicated **FIDO2 security key** for true independence.

> Name obscurity is a minor hardening measure, not the real control. The real controls
> are CA exclusion, a strong securely-stored credential, and **alerting on any use**
> (built in Section 8) — a break-glass sign-in should never happen, so every one is an
> investigation trigger.

![Break-glass holds Global Administrator](screenshots/03-breakglass-global-admin.png)
![svc-ea01 — MFA-capable, no licence, no groups](screenshots/21-svc-ea01-mfa-status.png)

---

## 4. Conditional Access

Policies follow a written standard: numbered `CA<nnn>`, one responsibility each,
break-glass excluded, and deployed **report-only first**, then enforced.

| Code | Policy | Applies to | Control |
|---|---|---|---|
| CA001 | Block legacy authentication | All users | Block |
| CA002 | Require MFA | All users (excl. break-glass) | Require MFA |
| CA003 | Require compliant device | Pilot user (scoped) | Require device compliant |
| CA201 | Finance — session controls | SG-Finance | Sign-in frequency (4h) |
| CA501 | Block access from outside the UK | SG-Sales | Block |
| CA301 | Block — high sign-in risk | SG-Finance | Block |
| CA302 | Require password change — high user risk | SG-Finance | Require password change |

**Why block legacy auth first:** legacy protocols (IMAP/POP/SMTP, old Office) can't do
MFA. Requiring MFA while leaving legacy auth open lets an attacker sign in over a legacy
protocol and skip MFA entirely — so you close that door before requiring MFA.

**Why Finance gets a session policy, not another MFA policy:** CA002 already gives
Finance MFA. A second "require MFA" there would be redundant. A department policy only
earns its place if it's *stricter* — here, shorter sessions for the sensitive-data team.

*(CA003 — require compliant device — is built and tested in Section 9.)*
*(CA501 — block access from outside the UK — is built and tested in Section 10.)*
*(CA301 — risk-based block — is built and tested in Section 11.)*
*(CA302 — user-risk remediation — is built and tested in Section 12.)*

![All three policies enforced](screenshots/04-ca-policies-all-on.png)

---

## 5. Testing & proof

Every policy was validated in **report-only**, then enforced and re-tested.

**Report-only first (the lifecycle):** before enforcing, the sign-in's **Report-only**
tab shows what *would* happen — CA002 would require MFA (`User action required`), CA201's
session control would apply — without actually challenging the user. This is the safe way
to see a policy's impact against real sign-ins before flipping it on.

![Report-only results on a sign-in](screenshots/05a-testing-report-only-tab.png)
![Report-only policy detail — matched, user action required](screenshots/05b-testing-report-only-detail.png)

**Normal user (David Clarke, Finance):** after enforcement, David was forced through MFA
setup (no skip); the policy detail shows **Matched** + Grant **Satisfied**.

![David — CA002 enforced, satisfied](screenshots/05c-testing-david-mfa-enforced.png)

**Break-glass (svc-ea01):** signs in without the *custom* MFA policy applying because
it's excluded — the policy detail shows the user assignment as **Not matched**. This
proves the exclusion works.

![Break-glass excluded — Not matched](screenshots/05d-testing-breakglass-not-matched.png)

---

## 6. Group-based licensing

Licences are assigned to the **dynamic groups**, not to individual users — so entitlement
self-maintains off the same Department attribute that drives membership.

- **Microsoft Intune Plan 1** and **Microsoft Entra ID P2** assigned to `SG-IT`, `SG-HR`,
  `SG-Finance`, `SG-Sales`.
- Every member **inherits** both licences automatically.

**Why it matters:** a new hire with `department = Finance` auto-joins `SG-Finance` and is
**auto-licensed** with no admin action; a leaver's attribute change removes them from the
group and **auto-reclaims** the seat. This is the same self-maintaining pattern as the
dynamic groups, extended to entitlement — it's how real orgs avoid paying for ghost
licences on people who have left.

**Single source of truth:** John Smith initially had a *direct* per-user Intune licence.
I removed it so his licence now comes **only** from `SG-IT` — one source of truth, no
duplicate assignments to reason about.

**Gotcha (real):** group-based licensing fails for any user without a **Usage location**
set — it surfaces as a red error on the group/user under *Errors & Issues*. Set the usage
location and the group re-processes automatically.

![Intune licensing — before (John direct + groups)](screenshots/08-licensing-intune-before-john-direct.png)
![Intune licensing — after (groups only, John inherited)](screenshots/09-licensing-intune-after-groups-only.png)
![Entra ID P2 assigned to the four groups](screenshots/10-licensing-p2-assign-to-groups.png)

---

## 7. Device enrolment (Entra join + Intune) — and the troubleshooting

Goal: get the Windows 11 VM joined to the tenant and managed by Intune, then prove it.
The happy path is short; the real learning was in the failures.

### The join

The VM was **Entra-joined** (not registered). `dsregcmd /status` confirms a genuine
corporate join:

- `AzureAdJoined : YES` — the device is joined to the tenant
- `AzureAdPrt : YES` — Primary Refresh Token present (device-wide SSO; only a real join
  gets this — proves join, not register)
- `DomainJoined : NO` — expected; this is cloud-only, no on-prem AD

![dsregcmd — AzureAdJoined: YES](screenshots/14-dsregcmd-entra-joined.png)
![dsregcmd — AzureAdPrt: YES (real join, not register)](screenshots/14b-dsregcmd-prt.png)

### BitLocker recovery via Entra key escrow

On the Entra join, Windows **automatic device encryption** turned BitLocker on (the VM
has TPM 2.0 + Secure Boot). A later **Secure Boot `dbx` change** altered the measurement
BitLocker seals its key to, so it dropped to recovery. Because the device is Entra-joined,
the recovery key was **auto-escrowed to Entra** — I retrieved it from the directory and
unlocked the drive. This both unblocked me and **proves key escrow works** for
Entra-joined devices. (The TPM-attestation errors in the enrolment log are a VirtualBox
artifact — a virtual TPM has no manufacturer EK certificate — and don't affect enrolment.)

![BitLocker recovery — Secure Boot policy changed](screenshots/13-bitlocker-recovery-secureboot.png)

### The enrolment failure, diagnosed to root cause

The device was Entra-joined but showed **MDM: None** — joined, but not Intune-managed.

![Device joined, but MDM: None](screenshots/12-device-joined-owner-ga-mdm-none.png)

**Root cause 1 — MDM user scope.** Auto-MDM enrolment never fired because the **MDM user
scope** (Entra → Mobility (MDM and MAM) → Microsoft Intune) was set to **None**. Setting
it to **All** fixes enrolment going forward — but doesn't retroactively enrol a device
that already joined, so I triggered it manually with `deviceenroller.exe /c /AutoEnrollMDM`.

![MDM user scope was None](screenshots/11-mdm-scope-none-rootcause.png)

**Root cause 2 — Conditional Access blocking the enrolment token.** It still failed, with
**Event ID 76** in the enrolment log: `Auto MDM Enroll: Device Credential (0x0), Failed
(Unknown Win32 Error code: 0x8018002a)`. The device-credential enrolment has to get a
token for the Intune enrolment endpoint — and **CA002 (Require MFA, all cloud apps)** sat
in front of it. A device credential **cannot perform interactive MFA**, so the token
request was blocked. A blanket "require MFA on everything" policy breaks device
enrolment.

![Enrolment error — Event 76, 0x8018002a](screenshots/15-enroll-error-event76-0x8018002a.png)

**The fix.** In production the correct remediation is to **exclude the Microsoft Intune /
Microsoft Intune Enrollment cloud apps** from the MFA policy, so enrolment can complete
while MFA stays enforced everywhere else. In this trial tenant those app service
principals weren't provisioned yet, so they weren't selectable in the exclusion picker —
so for the lab I **temporarily disabled CA002**, re-ran the enrolment, then re-enabled it.

![CA002 temporarily disabled for enrolment](screenshots/16-ca002-disabled-for-enroll.png)
![Enrolment-app exclusion not available in the trial tenant](screenshots/20-enroll-exclusion-not-available.png)

**Success.** The retry logged **Event ID 75** — `Auto MDM Enroll: Device Credential
(0x0), Succeeded` — and the device now shows **MDM: Microsoft Intune, Compliant: Yes** in
both Entra and the Intune admin center.

![Enrolment success — Event 75](screenshots/17-enroll-success-event75.png)
![Device — Entra: MDM Microsoft Intune, Compliant](screenshots/18-device-enrolled-entra-compliant.png)
![Device in the Intune admin center — Corporate, Compliant](screenshots/19-device-in-intune-compliant.png)

> **Acknowledged mistake / lesson:** the VM was Entra-joined using the **Global Admin**
> account rather than a standard departmental user. That's the wrong pattern — GAs should
> be cloud-only and never own or operate endpoints. Noted here deliberately: in the next
> iteration the endpoint is enrolled as a standard user, with the GA left off the device.

---

## 8. Detection & alerting with Microsoft Sentinel

Section 3 named the real control for a break-glass account: **alerting on any use**. The
account should never sign in, so every sign-in is an investigation trigger. This section is
where that control was actually built — in **Microsoft Sentinel**, Microsoft's SIEM, which
collects logs into one workspace and runs scheduled queries that raise an alert, and open an
incident, when they match.

> **Portal note:** Sentinel is now operated from the **Microsoft Defender portal**
> ("unified SecOps"), not the standalone Azure view — so the analytics rule is authored
> there. The move changed the address, not the workflow.

### The pipeline

A detection rule is only as good as the data under it, so the plumbing comes first:

- An **Azure subscription** (trial, Owner) and a **Log Analytics workspace**
  (`law-westbridge-lab`, UK South) — the store every log lands in.
- **Microsoft Sentinel** enabled on that workspace (trial — 10 GB/day free).
- The **Microsoft Entra ID** solution installed from the **Content hub**, which supplies the
  data connector and rule templates.
- The **Microsoft Entra ID data connector** wired up with **Sign-In Logs** turned on, so
  every sign-in flows into the workspace.

![Workspace deployed](screenshots/24-law-deployment-complete.png)
![Sentinel free trial active](screenshots/25-sentinel-trial-activated.png)
![Entra ID solution in Content hub](screenshots/26-contenthub-entra-id-solution.png)
![Entra ID connector — not yet connected](screenshots/27-connector-entra-id-disconnected.png)
![Sign-In Logs selected, applied](screenshots/28-connector-signin-logs-apply.png)
![Connector active, data flowing](screenshots/29-connector-active-data-received.png)

> **Two properties of log ingestion that bite you:** it's **forward-only** (only sign-ins
> *after* the connector goes live are captured — nothing backfills), and it's **delayed** (a
> sign-in takes roughly 15–30 minutes to surface in the table). Both matter for the rule's
> look-back window below.

### Verifying the data (KQL)

Before writing a rule, I confirmed the sign-ins were actually landing — a quick KQL query in
**Logs**:

```
SigninLogs
| where UserPrincipalName contains "svc-ea01"
```

The column that matters is **ResultType** — the outcome code: `0` = success, `50126` =
wrong password (the same code family the Entra sign-in screen surfaces).

![svc-ea01 sign-ins in Logs](screenshots/30-logs-kql-svc-ea01-signins.png)

> **Honest note:** the sign-ins here are my **own test logins**, including a run of failed
> password attempts while provisioning the account — not a real attack. It's useful anyway:
> a burst of failures followed by a success is precisely the shape of a password-guessing
> attack, so it's a faithful test of what the rule is meant to catch.

### The detection rule

A **scheduled analytics rule** — a saved query Sentinel runs on a timer, raising an alert
whenever it returns a hit:

- **Query:** the same KQL (any `svc-ea01` sign-in)
- **Severity: High** — break-glass use is never routine
- **MITRE ATT&CK: T1078 — Valid Accounts** (an attacker abusing a legitimate account)
- **Schedule:** runs every **5 minutes**, looking back **4 hours**
- **Entity mapping:** Account = `UserPrincipalName`, so the account surfaces as an
  investigable **entity** on the alert, not as plain text
- **Event grouping:** all matching sign-ins collapsed into **one** alert
- **Suppression:** on (5 hours) — fire once, then stay quiet, so the rule doesn't spam itself
- **Creates an incident** — the case an analyst actually works

![Rule — General + MITRE mapping](screenshots/31-rule-general-mitre-t1078.png)
![Rule logic + results simulation](screenshots/32-rule-logic-simulation.png)
![Query test — events returned](screenshots/33-rule-query-test-results.png)
![Incident settings](screenshots/34-rule-incident-settings.png)
![Review — validation passed](screenshots/35-rule-review-validation-passed.png)

> **A real misstep, kept in:** the first attempt set the **look-back to 1 hour**, and the
> test returned nothing. With ingestion running 15–30 minutes behind, a one-hour window can
> miss events entirely. Widening it to **4 hours** fixed it. The lesson generalises: the
> look-back must exceed the ingestion delay, or the rule silently under-fires.

### The result

The rule ran on its own schedule and raised a **High-severity incident** — *"Break-glass
account used - svc-ea01 sign-in"*:

- **Detection source:** Scheduled · **Service source:** Microsoft Sentinel
- **Category:** Initial Access · **24** related sign-in events
- `svc-ea01` mapped as the account **entity**

That closes the loop end to end: **sign-in → Entra → connector → workspace → rule → alert →
incident** — the full detection chain working with no one watching.

![Alert fired — break-glass sign-in](screenshots/36-alert-fired-breakglass-signin.png)

### Distinct from Identity Protection

Entra **ID Protection** independently flags `svc-ea01` as **at risk** — a separate control
worth not conflating:
- the **Sentinel rule** is a detection **I authored**;
- the **Identity Protection flag** is Microsoft's **built-in** risk engine, automatic.

Two mechanisms, one intent — keep eyes on this account.

### Next step

A **playbook** (Logic App) to **auto-notify** admins by email or Teams when the rule fires —
turning the alert into the "someone opened the emergency account" message that this whole
control was aiming at. The Sentinel lab runs on the free tier (10 GB/day); `rg-sentinel-lab`
gets **torn down** once the write-up is done, to keep it at zero cost.

---

## 9. Device compliance + Conditional Access "require compliant device"

Section 4 built Conditional Access; Section 7 produced a managed, enrolled device. This
section connects them: an **Intune compliance policy** that defines what a healthy device
is, and a **Conditional Access policy** that blocks access when a device isn't healthy. The
compliance policy is the health check; Conditional Access is the gate that enforces it —
neither does the job alone.

**How the two pieces fit together.** A compliance policy only *labels* a device: it checks
the device against its rules and marks it **Compliant** or **Not compliant**. It blocks
nothing. The CA control *"require device to be marked as compliant"* is a built-in control
that *reads* that mark at sign-in and blocks the user if it says Not compliant. The two are
joined by one thing on the device — the compliance flag. The policy sets it, CA reads it,
and CA never sees the individual rules — only whether the device passed. That one
true/false flag is the only thing that passes between Intune and Entra.

### Fix the fail-open default first

With **zero** compliance policies in place, the test VM already reported **Compliant** —
because the tenant default *"Mark devices with no compliance policy assigned as"* ships set
to **Compliant** (fail-open). That's there to make onboarding easy, not
because it's safe: a device nobody has checked shouldn't be trusted. Flipped it to **Not compliant** so a
device has to *earn* Compliant by passing a real policy.

![Compliance default set to Not compliant (fail-closed)](screenshots/47-compliance-default-failclosed.png)

> **Ordering matters.** Flip this default only once real policies cover the fleet —
> otherwise a "require compliant device" gate would strand every un-policied device at once.

### The baseline — CP-Win-Baseline

A Windows 10/11 compliance policy requiring **Firewall, Antivirus, Antispyware, Microsoft
Defender Antimalware, and Real-time protection**, assigned to **All devices** (compliance
is a property of the machine, not the user), with the action **mark device noncompliant
immediately**.

![CP-Win-Baseline — required rules](screenshots/39-compliance-settings-defender-rules.png)

What I left out was deliberate too: **BitLocker, Secure Boot and TPM** were left *Not
configured*. They sit under *"Device Health — Microsoft Attestation Service"* and need
the device to prove its boot state to Microsoft using a real TPM that carries a
manufacturer certificate. The endpoint is a VirtualBox VM whose virtual TPM has no
manufacturer certificate, so that check is unreliable — requiring them could mark the device
Not compliant for a setup reason, not a real one. Documented as a known VM-lab limitation
rather than faked. (The Defender-for-Endpoint risk grant was also left off — MDE isn't
onboarded, so it has no score to read.)

After a forced sync the device re-evaluated against the real policy and reported
**Compliant** — this time *earned* by passing the five rules, not handed out by the
fail-open default.

![Device Compliant — each rule passing](screenshots/46-device-per-rule-compliant.png)

### The gate — CA003: require compliant device

A Conditional Access policy whose single grant control is **require device to be marked as
compliant**, deployed **report-only first** (the same lifecycle as CA001/CA002/CA201).

![CA003 — require compliant device, report-only](screenshots/48b-ca003-policy-config.png)

Scoped to a **single pilot user**, not all users — on purpose:

> **"Require compliant device" is the classic admin self-lockout.** The only machine the
> admin uses here is a browser on a Linux PC, which can never be an Intune-compliant device — applying the
> policy to all users would block the admin from the tenant on the next sign-in. Scoping to
> a standard pilot user keeps the admin path clear. In production this covers all users,
> with admins working from their own locked-down, compliant machines — gated the hardest, not let through.

With the VM compliant, CA003 in report-only returned **Success** — Grant Controls
**Satisfied** — meaning the device would be allowed if enforced. (The sign-in must pass the
device identity to Entra; Microsoft Edge does this natively on an Entra-joined device, so
the test was run in Edge.)

![Report-only: Success — grant satisfied on the compliant device](screenshots/51-ca003-reportonly-success.png)

### Enforce → break → block → remediate

Flipped CA003 to **On**, then broke compliance deliberately — turned Windows Defender
Firewall **off** on the VM. After Intune re-evaluated, the device flipped to **Not
compliant**, and a fresh sign-in as the pilot user was **blocked** by Conditional Access.

![Access blocked — device not compliant](screenshots/54-ca003-block-noncompliant.png)
![Intune — device flipped to Not compliant](screenshots/55-device-noncompliant.png)

The sign-in log settles it: CA003 result **Failure**, **ResultType 53000** (device
not compliant / blocked by Conditional Access).

![Sign-in log — CA003 Failure (53000)](screenshots/56-signin-logs-ca003-failure.png)

> **Two timing lessons, both seen live.** The compliance flag doesn't update the instant you
> change something — it takes a few minutes to catch up, so testing too soon still reads
> "Compliant". And a session that's already signed in keeps working until its sign-in token
> refreshes — the browser had to be closed and reopened to get a new token, which then
> checked the new (Not compliant) flag and blocked. Conditional Access is checked when you
> sign in, not again while you're already signed in.

**Remediation:** turned the firewall back on → the device returned to **Compliant** → the
pilot user got access back on their own. The control fixes itself once the device is fixed
— the full loop: device setting → Intune result → compliance flag → Conditional Access
decision → access blocked or allowed.

---

## 10. Location-based Conditional Access — block access from outside the UK

Section 4 built Conditional Access around *who* you are (MFA, legacy auth) and Section 9
around *what device* you're on. This section adds a third kind of signal: *where the sign-in
comes from*. It's two pieces working together — a **named location** that defines "the UK",
and a Conditional Access policy that blocks anyone signing in from outside it.

### The named location — "UK"

A **named location** is a reusable label for a place: either a set of countries or a set of
IP ranges, saved under a name so policies can point at it. On its own it does nothing — it's
just the definition a policy reads.

I created a **Countries** location called `UK` containing the United Kingdom, resolved **by
IP address**. I left **"Include unknown countries/regions" off** on purpose: if Entra can't
resolve a sign-in's country, it's treated as *not* UK, so the block still catches it. For a
"UK-only" rule, unknown should fail closed, not slip through.

![Named location "UK" — Countries, resolved by IP](screenshots/57-named-location-uk.png)

### The policy — CA501

Following the policy-naming standard (network/location policies live in the CA5xx range),
the policy is **`CA501 - Sales - Block - All Apps - Outside UK`**.

- **Scope:** `SG-Sales`. Sales is the *travelling* team — which makes it the policy you'd
  argue about hardest in production, and the most honest one to demonstrate. It also keeps
  the blast radius off the admin: John Smith is IT, not Sales, so enforcing this can't lock
  the admin out.
- **Exclusion:** `svc-ea01` (break-glass). Redundant here — break-glass isn't in `SG-Sales`,
  so it was never in scope — but kept deliberately, because "break-glass is excluded from
  every blocking policy" is a habit worth doing without thinking, for the policies where it
  *is* load-bearing.
- **Target resources:** all cloud apps.
- **Grant:** **Block** — a flat deny, not a session tweak.

The location logic reads backwards from how you'd say it out loud. You can't pick "everywhere
except the UK" directly, so: **Include = Any location, Exclude = UK**. A sign-in from the UK
lands in the excluded hole, the policy skips it, and the user is allowed. A sign-in from
anywhere else stays in the net and is blocked.

Deployed **report-only first**, the same lifecycle as every other policy here.

![CA501 — SG-Sales, all cloud apps, block when outside the UK, report-only](screenshots/58-ca501-policy-config.png)

> **A real misstep, kept in.** The first version of CA501 matched *nothing* — every test
> sign-in came back "Not applied", from every country. The cause wasn't the location logic;
> it was that **Target resources had been left empty**. A Conditional Access policy with no
> target resource applies to no sign-in at all. What pinpointed it was the sign-in's
> **policy-detail pane**: the red X was on the **Resource** condition, not the Location.
> Setting target resources to all cloud apps fixed it. The lesson generalises — when a policy
> silently does nothing, read the per-condition result in the sign-in detail; it tells you
> exactly which assignment failed.

### Report-only proof (tested with a VPN)

**From the UK (no VPN):** CA501 returns **Not applied** — the Network condition is **Not
matched**, because the UK is the excluded location. The user is allowed, exactly as intended.

![Report-only: UK sign-in — Network not matched, policy not applied](screenshots/59-ca501-reportonly-uk-notapplied.png)

**From outside the UK (VPN to the Netherlands):** CA501 returns **Failure** — User matched,
Resource matched, Network **matched**, and the grant control is **Block**. In report-only
this means *it would have blocked*.

![Report-only: Netherlands sign-in — matched, would block](screenshots/60-ca501-reportonly-outside-uk-would-block.png)

> **"Match" isn't good or bad on its own — it depends on the grant control.** CA501 is a
> **Block** policy, so a *match* means *blocked*. CA003 (Section 9) is a **Grant** policy, so
> a match there means *you must satisfy a requirement* (a compliant device). Same word on the
> policy-detail pane, opposite outcome — worth keeping straight.

### Enforce → block

Flipped CA501 to **On** (safe to do: scoped to Sales, so the IT admin path stays clear),
then signed in again from outside the UK. This time it's a real block — *"You cannot access
this right now. Your sign-in was successful but does not meet the criteria to access this
resource."*

![Enforced: the real Conditional Access block page](screenshots/61-ca501-block-page.png)

The sign-in log settles it: the out-of-UK attempt is **Failure, error 53003** (access blocked
by Conditional Access), while the UK sign-ins in the same list come back **Success**. One
list, both outcomes.

![Sign-in log — 53003 block from outside the UK, Success from the UK](screenshots/62-signin-logs-ca501-failure.png)

> **Honest lab note — check the IP Entra actually sees, not what the VPN claims.** Getting a
> clean test took some fighting, and the reason was the VPN, not Entra. A VPN's advertised
> country isn't the whole story: each exit node's IP carries its own geolocation, and a server
> labelled "Bulgaria" showed up as the US in the sign-in log. The country gate decides on the
> geolocation of whatever IP actually arrives — not the country the VPN app picked, and not
> where you physically are. So confirm a location test against the **location field on the
> sign-in record itself**, not the VPN client. The broader caveat stands: location-based CA is
> a cheap, strong blast-radius reducer, but it reads a single signal — the apparent source IP —
> so it belongs *alongside* risk and device signals, not standing on its own.

### Next step

The same CA engine can act on **risk** rather than a fixed geofence — Entra **ID Protection**
scoring a sign-in as risky (impossible travel, an unfamiliar sign-in) and a risk-based policy
stepping up or blocking on that. That's the next section.

---

## 11. Risk-based Conditional Access — Entra ID Protection and automated defenses

Section 10 added *where* a sign-in comes from. This section adds *risk*: Entra **ID
Protection** scores every sign-in and every account, and a Conditional Access policy acts on
that score. It's the richest control here — and the one that taught the most, mostly by going
wrong.

### Two engines — ID Protection scores, Conditional Access acts

The split matters, because conflating the two is where the confusion starts:

- **Entra ID Protection** is Microsoft's built-in risk engine. It runs detections — *atypical
  travel*, *anonymous IP*, *malicious IP*, *password spray*, *leaked credentials* — and rolls
  them into two scores: a **sign-in risk** (how likely *this login* isn't the real owner) and
  a **user risk** (how likely *the account* is compromised).
- **Conditional Access** reads that score as a condition and applies a control. CA never sees
  the individual detections — only the resulting level (None / Low / Medium / High).

ID Protection is the brain; Conditional Access is the hands.

> **"Impossible travel" isn't the test vehicle.** The textbook impossible-travel case is ID
> Protection's *atypical travel* detection — but it's an **offline** detection: computed in a
> batch *after* the sign-in, against a baseline the engine learns over time, and deliberately
> VPN-aware to cut false positives. So it surfaces hours later and can't be triggered on cue.
> The controllable detection for a lab is **anonymous IP** — a sign-in over Tor fires it in
> real time. Everything below is driven by that.

### CA301 — block on High sign-in risk (Finance)

A Conditional Access policy whose condition is **sign-in risk** and whose grant is **Block**:

- **Name:** `CA301 - Finance - Block - High Sign-in Risk`
- **Scope:** `SG-Finance`, excluding `svc-ea01` (break-glass)
- **Target resources:** all cloud apps
- **Condition:** sign-in risk **High**
- **Grant:** **Block**

Scoped to Finance on purpose — David Clarke is the test subject, and keeping it off IT means
the admin (John Smith) can't be locked out by it. Same blast-radius logic as CA501. Deployed
**report-only** first.

> **A real misstep, kept in — the risk condition is a *set*, not a floor.** The first
> report-only test matched nothing, even though the Tor sign-in was clearly risky. The sign-in
> was scoring **High**; the policy had only **Medium** ticked. The sign-in-risk condition is an
> *exact set of levels you select*, **not** "this level and above" — so a High sign-in slipped
> straight through a Medium-only policy. The fix was to tick **High**. The lesson generalises:
> tick every risk level you actually mean to cover; selecting one does not imply the ones above
> it.

### Report-only proof (tested over Tor)

**Risky sign-in (Tor exit, anonymous IP → High):** CA301 matched — User, Resource and
**Sign-in risk: High** all matched, grant **Block**. In report-only the result is **Failure**,
meaning *it would have blocked*.

![Report-only: High sign-in risk matched, would block](screenshots/64-ca301-reportonly-high-would-block.png)

**Normal sign-in (no Tor, no risk):** CA301 returned **Not applied** — **Sign-in risk: None →
Not matched**. The control is precise: it catches the risky login and leaves normal access
untouched.

![Report-only: normal sign-in, sign-in risk None, not applied](screenshots/65-ca301-reportonly-normal-notapplied.png)

> **Sign-in risk is per-login; user risk is per-account.** CA301 reads **sign-in risk** — the
> risk of *this* authentication. It does not read **user risk** — the standing risk on the
> account. A clean login from a risky-standing user still scores low sign-in risk and is not
> blocked. That distinction becomes the whole story below.

### Enforce → and a self-inflicted cascade

Enforced, CA301 produces the same real block page and **53003** sign-in error as CA501
(Section 10) — a risk-driven block rather than a location-driven one. What was more instructive
was what happened while stress-testing it: hammering the policy with repeated Tor sign-ins
didn't just trigger CA301 — it tripped **three independent Microsoft defenses at once**,
because a burst of logins from anonymous and malicious IPs is indistinguishable from a real
attack.

![David flagged High risk in ID Protection](screenshots/71-id-protection-david-selected-remediation.png)

The sign-in log tells the layered story, and the error code identifies *which* defense fired:

- **50053** — threat-intelligence **malicious-IP block** (the Tor exit was on Microsoft's
  list; refused regardless of password)
- **50057** — the **account was disabled** (more on who did this below)
- **53003** — **Conditional Access block** (CA301 acting on the High sign-in risk)

![Sign-in log — the three error codes across the incident](screenshots/73-signin-logs-cascade-50053-50057-53003.png)

They sit at different stages of the pipeline — **credentials → account enabled? → Conditional
Access** — so when one fails, the later stages never run (the 50053 and 50057 rows show
Conditional Access as *Not applied*). Reading the error code tells you which layer you're
fighting, top-down.

> **A block-only risk policy has no self-service recovery.** Once David was flagged High, CA301
> blocked every risky sign-in — and a block offers no "prove yourself" step, so he couldn't
> remediate his own way back in. Only an admin clearing the risk restored access. The
> evaluation rule underneath: **Block wins over every grant.** If a block policy and a
> remediation policy both apply to the same sign-in, the block wins and the remediation never
> runs — so a *blocked* sign-in can never self-remediate. That is the whole argument for pairing a block
> (for the genuinely dangerous) with a remediation policy (for the recoverable), and for
> scoping blocks carefully.

### Who disabled the account — the audit log answer

The **50057** (account disabled) was the surprise. The sign-in log says *what* (disabled); only
the **audit log** says *who*. Filtering it for David's *Disable account* event and reading
**Initiated by (actor)** gives the answer: not a human, not ID Protection, not Conditional
Access, but an **Application** — **Microsoft Defender for Identity** (service principal,
User-Agent `kiota-dotnet`, i.e. an automated Graph call).

![Audit log — account disabled by Microsoft Defender for Identity](screenshots/74-audit-log-defender-disable-account.png)

This was **Microsoft Defender's automatic attack disruption**: the clustered detections
(password spray + malicious IP + anonymous IP) looked like a real account takeover, so Defender
automatically **disabled** the account to contain it — one minute after the High-risk event.
The distinction worth keeping straight:

- **Entra ID Protection** scores risk; **Conditional Access** acts on the score by blocking the
  *sign-in*. Neither disables the account.
- **Microsoft Defender XDR** (via Defender for Identity) is a *separate* product that can act
  to contain a threat — including disabling the **account** outright.

Three different systems, three different responses, all firing on the same self-inflicted
noise.

### Recovery

Getting David back took peeling the layers off in order:

- **Re-enable the account** (Users → David → *Account status* → Enabled). This clears 50057;
  nothing else can.
- **Remediate the risk** (ID Protection → Risky users → select David → **Confirm user safe**,
  since it genuinely was a false positive from testing). This clears the High state that CA301
  was blocking on.

![Dismiss / confirm-safe the user's risk](screenshots/72-dismiss-user-risk-confirm.png)

Both propagate on a delay (a few minutes), and because Conditional Access is evaluated at
sign-in, recovery only shows up on a **fresh, clean** (non-Tor) login — an already-attempted
sign-in won't re-evaluate.

> **Honest lab note.** The entire cascade was self-inflicted test noise — the same character as
> the Section 8 note about the failed-password burst being my own doing. The policy was
> configured correctly and did exactly its job; the mistake was the **test method**. Don't
> stress-test a block policy by hammering an anonymiser against a live user you then need to
> sign in as. And a new tenant has almost no behavioural baseline, so ID Protection is noisy
> early — another reason to roll risk policies out report-only first, and to prefer
> *remediation* over a *block* until the baseline matures.

### Next step

The counterpart to a block is a **remediation** policy. **CA302** — a **user-risk** policy
requiring a **secure password change** — lets a flagged account self-remediate (passing the
password change clears the user risk). It can be triggered on demand with the admin
**"Confirm user compromised"** action and a clean browser — no Tor, no cascade.

---

## 12. User-risk remediation — the self-healing counterpart (CA302)

Section 11 built the **block** — CA301 denies a dangerous *login* on high sign-in risk, with no
way back for the user. This section builds its counterpart: **remediation** — CA302 lets a
flagged *account* heal itself on high user risk. Together they're the pair the Section 11
dead-end lesson called for: block the genuinely dangerous, give the recoverable a way back.

The two map cleanly onto the two signals:

- **CA301** reads **sign-in risk** (this login) → grant **Block**
- **CA302** reads **user risk** (the account's standing) → grant **require secure password
  change**

The password change is the point: completing it **clears the user risk automatically** — the
user recovers *themselves*, with no admin dismiss.

### CA302 — require password change on High user risk (Finance)

- **Name:** `CA302 - Finance - Require Password Change - High User Risk`
- **Scope:** `SG-Finance`, excluding `svc-ea01` (break-glass)
- **Target resources:** all cloud apps
- **Condition:** user risk **High**
- **Grant:** **require password change** (Entra forces **MFA** first — you can't reset a
  password you can't prove you own)

Deployed **report-only** first, the same lifecycle as every other policy here.

> **High-only on purpose.** A forced password reset is a heavy control. Firing it on *Medium*
> would nag legitimate users constantly — especially in a new tenant where ID Protection is
> still noisy. User-risk remediation is a **High-only** control; Medium user risk is left to
> monitoring, where it either ages out or climbs to High and gets caught here.

### Report-only proof (no Tor needed)

Unlike the sign-in-risk block, this one needs **no Tor** — user risk can be raised on command.
The admin action **"Confirm user compromised"** sets the account to **High** user risk
deterministically.

![Confirm user compromised — sets user risk to High on demand](screenshots/75-confirm-user-compromised.png)

> **This is the test setup, not the remediation.** Confirming compromised *creates* the risk
> (standing in for a real attack). The remediation is the user's password change later — the
> admin click here and the self-heal are two different steps by two different people.

With David at High user risk, a clean sign-in shows the split live: **CA302** matches on **User
risk: High** and returns **"User action required"** (it would force the password change), while
**CA301** doesn't fire at all — the login's **sign-in risk is None**. Same clean login: the
block ignores it, the remediation catches it.

![Report-only: CA302 user risk matched, would require password change](screenshots/76-ca302-reportonly-user-risk-matched.png)

### Prerequisite — enable SSPR

The "secure password change" self-remediation runs on **self-service password reset**; without
it, the forced change has nothing to complete against. Enabled SSPR under *Protection →
Password reset* (set to **All** — admins are always enabled, so this covers end users like
David).

![SSPR enabled for all users](screenshots/77-sspr-enabled-all.png)

### Enforce → self-remediation

Flipped CA302 to **On** and signed in as David from a clean browser. He was taken straight into
the **forced password change** — pass MFA, choose a new password.

![Forced password change at sign-in](screenshots/78-forced-password-change.png)

Completing it cleared the risk **on its own**: David flipped to **Remediated / None** in Risky
users, with no admin dismiss. The account healed itself by doing the one thing the policy
demanded.

![David — Remediated, risk None](screenshots/79-id-protection-david-remediated.png)

> **This is the "self" in self-remediation.** Contrast the two halves: CA301's **block** is a
> dead-end — the user can't recover, an admin must clear the risk (Section 11). CA302's
> **remediation** hands the user the fix — they clear their own risk by completing the password
> change. Block the dangerous; let the recoverable heal themselves.

### The complete risk matrix

Both signals are now covered at High, with both patterns:

- **Sign-in risk High → Block** (CA301)
- **User risk High → require password change** (CA302)

For completeness, the rest of the reference matrix — described, not built:

- **Sign-in risk Medium → require MFA** — a legitimate remediation layer, but **redundant as a
  gate** in this tenant (CA002 already forces MFA on every sign-in), so it would add
  remediation, not a new challenge.
- **User risk Medium → (nothing)** — forcing password resets on Medium is too aggressive;
  user-risk remediation stays High-only.

> **The recurring lesson, one more time: Entra is eventually consistent.** Confirm-compromised,
> the SSPR change, and the risk clear each took a few minutes to apply — test too fast and you
> read stale state. It has shown up at every turn in this lab (CA propagation, log ingestion,
> the compliance flag, risk remediation). Verify the state and wait before deciding something is
> broken.

### Next step

SSPR is now enabled (pulled forward from the roadmap). Remaining: **PIM** (just-in-time admin),
**RBAC** (scoped Helpdesk Admin for Mark Reed), a **FIDO2** key for break-glass, and the
break-glass **auto-notify playbook** (the Sentinel alert from Section 8).

---

## 13. Re-enrolment as a standard user — the Section 7 correction

Section 7 got the VM enrolled but flagged its own flaw: it was joined as the **Global Admin**.
This section fixes that — the endpoint rebuilt and re-enrolled as a **standard departmental user**
(Mark Reed), with the GA kept off the device. The clean result took longer than the join itself,
because the first instinct — reusing the old VM — backfired, and the failure was the instructive
part.

### The wrong way back in — a cached-credential lockout

The plan was to reuse the existing box: leave the Entra join (`dsregcmd /leave`) and re-join as
Mark. It broke at the lock screen — after leaving the join, Windows rejected Mark's password even
after an Entra reset, even typed character by character.

The cause is a split worth meeting once: **an un-joined device validates the password offline,
against a locally cached hash from the last successful online sign-in — not against Entra.** The
reset never reached the box (it had left the tenant; nothing syncs to it), so the lock screen kept
checking a stale secret while the new password only worked *online*. The tell was unmistakable —
the **browser** signed Mark in fine (online, against Entra) while **Windows** refused the same
password (offline, against the cache). Same credential, different validator.

There was also no way around it on the machine: Windows 11 shows no **"Other user"** option once a
single Entra account is the only profile and the join is gone, the one local account present wasn't
an enabled tile, and there was no snapshot to roll back to.

> **Cut losses — don't fight a locked VM to save a rebuild.** The goal is a *clean* device owned by
> a standard user, which is ~15 minutes fresh. Forcing an offline password reset through Windows
> Recovery would have been slower and more fragile than a rebuild, and would have left join cruft
> behind. The right call was to rebuild, not to win the argument with the old box. Knowing when to
> stop reusing a broken machine is itself the lesson.

### The clean enrolment

Fresh Windows 11 VM, identity correct from the first screen: signed in **as Mark Reed** — a standard
user, not the GA. Mark passed MFA at the join, and auto-MDM completed with no intervention.

`dsregcmd /status` confirms it — `AzureAdJoined: YES`, `DeviceAuthStatus: SUCCESS`, TPM-backed key:

![dsregcmd — Entra-joined, device auth success](screenshots/81-dsregcmd-entra-joined-success.png)

And the failure we braced for never fired. In Section 7, **CA002 (Require MFA)** blocked the
headless device-credential enrolment token (`0x8018002a`) because a device credential can't perform
interactive MFA. This time the join rode **Mark's own interactive sign-in** — he completed MFA
himself at join time — so the enrolment token was issued and auto-MDM succeeded, with CA002 left
fully enforced. No exclusion, no disabling the policy. The difference is the actor: a user joining
interactively can satisfy MFA; the device-credential path in Section 7 couldn't.

In the Intune admin center the device lands **Corporate, Compliant**, **primary user Mark Reed** —
the ownership that was wrong before:

![Intune — device Compliant, primary user Mark Reed](screenshots/82-intune-device-compliant-markreed-owner.png)

Entra → Devices settles it at the directory level and shows the hygiene detail: **one device**, join
type Microsoft Entra joined, **Owner: Mark Reed**, MDM Microsoft Intune. No stale `DESKTOP-C1AJMGF`
record left behind — leaving the old join cleaned out its object automatically.

![Entra Devices — single device, owned by Mark Reed](screenshots/83-entra-devices-markreed-single-owner.png)

The sign-in log carries the whole arc in one view: Mark's failed attempts during the lockout window
(`530003`, and `50055` — the just-reset password still in its expired/must-change state) at ~19:50,
then the clean **Windows Sign In — Success** after the rebuild.

![Sign-in log — lockout failures, then a clean Windows sign-in](screenshots/80-signin-logs-markreed-failures-then-success.png)

> **The compliance flag lags across views — again.** Straight after enrolment the device blade read
> **Compliant** while the Windows-devices list still showed **Not evaluated** for a few minutes; a
> forced **Sync** and a short wait lined them up. Not a fault — the two views refresh on different
> cadences, and compliance is computed and propagated only after the device reports in. The same
> eventual-consistency pattern seen at every turn in this lab.

> **Acknowledged in Section 7, corrected here.** The endpoint is now owned and operated by a standard
> user, with the Global Admin kept off the device — cloud-only, as it should be. The detour through
> the lockout wasn't wasted: offline cached logon, why a password reset is online-only, and the
> judgment to rebuild rather than fight a locked box are all endpoint-support fundamentals.

---

## 14. Least-privilege just-in-time admin — PIM + RBAC (Mark Reed)

Section 3 assigned admin power directly to accounts and left a roadmap item: **just-in-time admin**.
Section 12's next-step named it precisely — **PIM** plus a scoped **Helpdesk Administrator** for Mark
Reed. This section builds it: Mark goes from "standing admin or nothing" to **zero standing privilege,
elevated on demand**. Two layers compose:

- **RBAC** decides *what* Mark can do — assigned to a **group**, never to Mark directly.
- **PIM** decides *when* — the group holds the role as **eligible**, not active.

Mark's resting state is therefore **no admin at all**:
`Mark —(permanent member)→ SG-Helpdesk —(eligible, JIT)→ Helpdesk Administrator`.

### The role-assignable group

`SG-Helpdesk`, a Security group with **"Microsoft Entra roles can be assigned to the group" = Yes**, one
permanent member (Mark). Two constraints proved in-product, both echoing the Section 2 dynamic-group rule
from the other direction:

- Turning the role-assignable toggle on **forces Membership type to Assigned** — the Dynamic option greys
  out. (Section 2: a dynamic group can never be role-assignable. Same wall, both sides.)
- The flag is **set-once** — you can't convert an existing group into a role-assignable one, or back.

![SG-Helpdesk — role-assignable security group](screenshots/86-sg-helpdesk-group-overview.png)

> **"Permanently eligible" is not standing admin.** The group holds Helpdesk Administrator as an
> **Eligible** assignment, not Active — assigned Eligible *from the start*, never granted Active and
> converted later (which would open a window of live standing admin, however brief). Eligibility is the
> standing thing; the privilege stays off until activation.

![Eligible assignment — SG-Helpdesk / Helpdesk Administrator](screenshots/87-eligible-assignment-verified.png)

### The activation policy

| Setting | Value |
|---|---|
| Activation maximum duration | 8 hours |
| On activation, require | Azure MFA |
| Require justification | Yes |
| Require approval | No (no approver) |

Approval is **off** on purpose. Self-service activation is **not** an authorization check — that decision
already happened when Mark was made *eligible*. Activation adds an **MFA re-challenge, a logged
justification, auto-expiry, and zero resting exposure** — not a human gate.

> **Match control strength to blast radius.** Helpdesk Administrator (resets non-admin passwords, used
> often) → self-service + MFA + audit. Global Admin (owns the tenant, rare) → add a human approver. You
> don't put an approval bottleneck on a low-risk, high-frequency role.

I also weighed **Password Administrator** (narrower — password resets only) against **Helpdesk
Administrator** and chose Helpdesk: a real helpdesk role covers more than resets, so Password Administrator
would have been *too* narrow. The least-privilege control here is the JIT activation, not shrinking the
role to a single task.

> **Least privilege is the narrowest role that covers the *actual* job — not the narrowest role in the
> catalogue.**

### Proof — end to end

Signed in **as Mark, on his compliant Windows VM** (the box re-enrolled in Section 13).

**Baseline — zero standing admin.** My roles → Eligible lists Helpdesk Administrator; Active is empty.

![Mark — eligible, nothing active](screenshots/88-mark-eligible-role-before-activation.png)

**Just-in-time activation** — justification + MFA, three stages to success.

![Activation completed — three stages green](screenshots/99-pim-activation-stages-completed.png)

**The scoped task works** — activated Mark resets a standard user's password (David Clarke, Finance).

![Reset David's password — success](screenshots/92-reset-david-password-success.png)

**The built-in boundary holds** — activated Mark **cannot** reset John Smith's (Global Admin) password.
The role physically can't touch a higher-privileged admin; there's no setting for this, it's baked into
the role.

![GA password reset blocked](screenshots/94-ga-password-reset-blocked.png)

Then Mark deactivates when done rather than waiting out the 8-hour expiry — a clean teardown, and every
step above is logged (the audit trail is the whole subject of Section 15).

> **PIM removes the standing *cleanup* burden, not just standing access.** Zero standing admin →
> self-activate (justification + MFA) → scoped power for a bounded window → can reset a normal user but
> not an admin → self-expiring. The privilege turns itself off; nobody has to remember to revoke it.

---

## 15. Reconstructing "who did what to whom" in Sentinel — the audit-log pipeline

Section 8 stood up Microsoft Sentinel and shipped **sign-in** logs into it to alert on break-glass use.
This section extends the pipeline to **audit** logs and asks a harder question: when an admin elevates
just-in-time (Section 14) and acts on another user, can the SIEM reconstruct the full **who → what →
whom**?

### Why not just read the portal audit log

The Entra portal audit log is flat and single-table: one real action — Mark's password reset of David —
fans out into a dozen rows across different services (PIM, Core Directory, Self-service Password
Management), with no way to join to sign-in context, a 30-day window, and no alerting.

![Entra portal audit log — one action, many rows](screenshots/96-entra-audit-log-portal.png)

### A silently broken pipeline — caught, not assumed

I expected the Section 14 activation and reset events to be queryable in the workspace
(`law-westbridge-lab`). They weren't. A recency check told the real story:

```kql
union isfuzzy=true AuditLogs, SigninLogs
| where TimeGenerated > ago(30d)
| summarize Count=count(), Newest=max(TimeGenerated), Oldest=min(TimeGenerated) by Type
```

**SigninLogs** newest = current; **AuditLogs** newest = frozen two weeks earlier. Every audit row came from
a single ~13-minute window and nothing since. Root cause: the Entra diagnostic setting
`AzureSentinel_law-westbridge-lab` had **AuditLogs unchecked** — SignInLogs was forwarding, AuditLogs was
not. It had run for ~13 minutes when the setting was first created, then been dropped.

![Root cause — AuditLogs category disabled](screenshots/97-diagnostic-setting-auditlogs-disabled.png)
![Fix — AuditLogs re-enabled](screenshots/98-diagnostic-setting-auditlogs-enabled.png)

Two hard constraints hit during the fix:

- **Diagnostic settings don't backfill.** Re-enabling recovers nothing — the gap is permanent, and the
  lost events had to be **regenerated** (re-running the Section 14 activation and reset) to get anything
  into Sentinel at all.
- **First-event ingestion lag.** After re-enabling, the first audit events took hours to land (pipeline
  cold-start), then settled to ~2–3 minutes steady-state.

> **Monitor log-source *health*, not just the logs.** Sign-in telemetry looked perfectly healthy and every
> view was green while **audit logging had been silently dead for two weeks**. In a real breach that reads
> as "who signed in" with *no record of what admin changes they made*. It only surfaced from a deliberate
> `summarize max(TimeGenerated) by Type` recency check — the kind worth running on a schedule, with an
> alert when a source stops ingesting. Section 8 warned that ingestion is forward-only and delayed; this
> is the failure mode one step worse — not delayed, *stopped*.

### Reconstructing the actor — reliable; the target — it depends

With data flowing, **`InitiatedBy`** cleanly carries the actor on every row — either a user
(`InitiatedBy.user.userPrincipalName`) or a service principal (the `MS-PIM` app, which performs the
automated half of a PIM activation).

![InitiatedBy — the actor (Mark Reed, or the MS-PIM service principal) on the PIM role events](screenshots/100-sentinel-auditlog-initiatedby-raw.png)

The **target** is where it gets honest. There is no universal target field:

- **PIM role operations** carry a clean target in `TargetResources` — the role object and the affected
  member on an activation or deactivation.
- **The password-reset event does not.** The `ResetPassword` operation that reaches Sentinel has an
  **empty** target, and David — the user whose password was reset — is absent from the audit events by
  **name *and* object ID**: `search "david"` and `search "<David's object ID>"` both return nothing
  against AuditLogs.

> **"who → what" is reliable; "who → what → *whom*" is schema-dependent per operation.** The *same* real
> action emits several audit events across services, and the target identity sits in some and not others.
> Admin password-reset is an unusually weak case; role, group, CA and user-management changes carry clean
> targets. Knowing *which* operations drop the target is the actual skill — you don't assume the field is
> always there.

### Entity pivoting — finding the target across tables

Entities are referenced by **immutable object ID (GUID)**, not by name — because names and UPNs change and
an audit trail has to survive a rename. Pivoting on David's object ID across **both** tables found him —
not in AuditLogs, but in **SigninLogs**:

```kql
union AuditLogs, SigninLogs
| where TimeGenerated > ago(6h)
| search "<David's object ID>"
| project TimeGenerated, Type, OperationName, AppDisplayName, ResultType
| sort by TimeGenerated desc
```

Every hit was a **SigninLogs** row, all **blocked by Conditional Access (ResultType 53003)** — David has
no compliant device, so the require-compliant-device gate (Section 9) refused each attempt.

> **The admin's actions live in AuditLogs; the target's activity lives in SigninLogs.** The complete
> picture is **cross-table, keyed on the object ID** — not one magic row. That's the real shape of an
> investigation, and it's exactly what the flat portal log can't do.

### Enrichment — resolving GUIDs to names, one timeline

Resolved object IDs to names with a hardcoded lookup (a manual stand-in for Sentinel's **`IdentityInfo` /
UEBA**, which populates this automatically tenant-wide) and `union`-ed the two tables into one
chronological, readable timeline:

```kql
let IdMap = datatable(MapId:string, MapName:string)
[
  "<Mark's object ID>",  "Mark Reed",
  "<David's object ID>", "David Clarke",
  "<John's object ID>",  "John Smith"
];
let AdminActions =
    AuditLogs
    | where TimeGenerated > ago(6h)
    | extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
    | extend TargetId = tostring(TargetResources[0].id)
    | join kind=leftouter (IdMap) on $left.TargetId == $right.MapId
    | project TimeGenerated, Who=Actor, Action=OperationName, ToWhom=coalesce(MapName, tostring(TargetResources[0].displayName), "-"), Result;
let AccessAttempts =
    SigninLogs
    | where TimeGenerated > ago(6h)
    | where UserId == "<David's object ID>"
    | project TimeGenerated, Who=UserPrincipalName, Action=strcat("Sign-in: ", AppDisplayName), ToWhom="(self)", Result=strcat("Blocked by CA (", tostring(ResultType), ")");
union AdminActions, AccessAttempts
| sort by TimeGenerated asc
```

The result reads as a plain-English incident: **Mark Reed** deactivates then re-activates Helpdesk
Administrator (PIM), looks up a user and runs a `ResetPassword`; **David Clarke** then attempts to sign in
repeatedly — Azure Portal, OfficeHome, Office 365 — every one **blocked by CA (53003)**. The one honest
cell: the `ResetPassword` rows show `ToWhom = "-"`, the operation whose target the audit event doesn't
carry. The limitation is visible, not hidden.

![Named cross-table timeline — the enrichment payoff](screenshots/101-sentinel-named-timeline-enrichment.png)

> **This is what a SIEM adds over the portal, which can neither join tables nor resolve GUIDs.** Assembling
> fragmented, ID-keyed telemetry into a named human narrative *is* the SOC analyst's work — if the SIEM
> handed it over as a finished sentence, the analyst role wouldn't need to exist. GUID→name resolution via
> a join (`IdentityInfo` in production) is the enrichment step that makes the raw data legible.

### Next step

Two follow-ups: replace the hardcoded `IdMap` with a real **`join` to `IdentityInfo`** (needs UEBA /
Entity behavior enabled) so GUID→name resolution is automatic and tenant-wide; and add a **scheduled
health rule** that alerts when a log source stops ingesting — the gap this section opened with should never
go two weeks unnoticed.

---

## Key findings / lessons learned

- **A blanket "require MFA on everything" blocks MDM enrolment.** The device-credential
  enrolment can't satisfy MFA, so it fails with `0x8018002a`. Fix by **scoping an
  exclusion** for the enrolment apps and **testing in report-only first** — not by
  disabling MFA at scale. (Disabling the policy was a one-device *lab* shortcut.)
- **MDM user scope must be set *before* the join**, or auto-enrolment never fires —
  the device joins Entra but never lands in Intune.
- **BitLocker key escrow to Entra works** and is the recovery path for Entra-joined
  devices — confirmed by recovering the key after a Secure Boot change forced recovery.
- **GAs don't own or operate endpoints.** Caught myself joining the VM as the Global
  Admin; corrected as a least-privilege lesson.
- **Keep multiple tenants isolated in the browser.** Stale sessions from old/abandoned
  tenants cached in one browser caused cross-tenant sign-in errors (AADSTS50020,
  "username/MFA incorrect"). The fix is separate browser profiles / tenant-specific URLs —
  a browser session is an identity that outlives what you think you're logged in as.
- **Report-only is not "off."** It evaluates and logs every sign-in without enforcing —
  results live in **Sign-in logs → Report-only**, not in the Audit log.
- **Audit log vs Sign-in log:** audit = directory *changes* (who did what admin action);
  sign-in = who *authenticated*, from where, and which CA policies applied.
- **Don't read permission off the UI.** A button being clickable doesn't mean the action is
  allowed — the check happens when you click, not before. Always confirm which account is
  actually performing the action: who you're signed in as in the browser can differ from who's
  logged into Windows.
- **An already-signed-in session beats a new policy.** Conditional Access is checked when
  you sign in and get a token — not again afterwards. A browser that's already signed in
  keeps working until the session times out or you revoke it. Limit it with **sign-in
  frequency**, **no persistent browser session**, and **revoking sessions**.
- **Microsoft's admin-portal MFA mandate is separate** from custom CA, and now applies to
  **all** admins including break-glass — so break-glass carries a registered strong method.
- **Log ingestion is forward-only and delayed.** A scheduled rule only sees sign-ins that
  arrive *after* the connector is live, and events take roughly 15–30 minutes to land — so a
  look-back window shorter than that delay silently misses them. Size the window to the
  ingestion lag, not to the clock.
- **A SIEM turns a log into a detection.** Reading a sign-in log by hand is manual and
  after-the-fact; a scheduled analytics rule evaluates it on a timer and opens an incident
  automatically — detection that runs without anyone watching.
- **Compliance measures; Conditional Access enforces.** They're separate systems, joined
  only by one true/false flag on the device — Conditional Access reads the result, never the
  individual rules.
- **"No compliance policy assigned = Compliant" is the shipping default** (fail-open, for
  onboarding). The safe default is to flip it to Not compliant — but only *after* your
  policies cover the devices, or every device without a policy suddenly counts as Not compliant.
- **Boot-security checks (BitLocker / Secure Boot / TPM) don't work reliably on a VirtualBox
  virtual TPM** — it has no manufacturer certificate, so the device can't prove its boot
  state. A real VM-lab limitation, documented rather than faked.
- **"Require compliant device" is the number-one admin self-lockout.** Point it away from
  the only machine the admin can use (here, a Linux host that can't be enrolled), or give
  admins their own locked-down compliant machine — never let admin accounts skip the device
  check.
- **The compliance flag updates on a delay.** It takes a few minutes to catch up after a
  device change; test the gate too soon and you're reading the old state.
- **A Conditional Access policy with no target resource matches nothing.** It silently
  applies to zero sign-ins, from every location. The sign-in's policy-detail pane shows a
  per-condition result — the red X on **Resource** (not Location) is what pointed to the
  cause. When a policy does nothing, read the detail pane; don't guess.
- **"Block outside the UK" is Include *Any location*, Exclude the trusted country.** There's
  no "everywhere except" option — you include every location and carve out the allowed one.
  The allowed country lands in the exclusion and passes; everything else is blocked.
- **A location policy is only as trustworthy as the IP the sign-in presents.** The country
  Entra enforces on is the geolocation of the exit IP it sees — which can differ from the
  country a VPN advertises (a "Bulgaria" exit geolocated to the US in testing) and never
  matches your physical location. Verify against the location on the sign-in record, and pair
  location CA with risk and device signals rather than leaning on it alone.
- **"Match" depends on the grant control.** On a Block policy a matched sign-in is blocked;
  on a Grant policy a matched sign-in must satisfy a requirement (MFA, compliant device).
  Same word on the detail pane, opposite result.
- **A sign-in-risk condition is a set of levels, not a floor.** Ticking Medium catches *only*
  Medium; a High sign-in slips straight through. Select every level you mean to cover.
- **A block-only risk policy is a dead-end.** It has no self-service remediation, and Block
  wins over every grant — so a blocked sign-in can't self-remediate. Pair a block (for the
  worst) with a remediation policy (for the recoverable), and clear a blocked user's risk from
  the admin side.
- **The error code tells you which defense fired.** `50053` = threat-intel malicious-IP block,
  `50057` = account disabled, `53003` = Conditional Access block — at the credential, account
  and CA stages respectively. When one fails the later stages don't run, so read the code and
  work the layers top-down.
- **ID Protection scores, Conditional Access acts, Defender disrupts — three separate systems.**
  ID Protection never disables an account and CA only blocks the sign-in; the automatic
  *account* disable came from **Microsoft Defender's attack disruption** (audit-log actor =
  Microsoft Defender for Identity). The **audit log**, not the sign-in log, names who performed
  an admin action.
- **Atypical travel is an offline detection** — computed after the fact, against a learned
  baseline, and VPN-aware — so it can't be triggered on demand. A controllable lab trigger for
  sign-in risk is an anonymous-IP (Tor) sign-in.
- **User-risk remediation is self-service; a block is not.** A user-risk policy that requires a
  secure password change lets a flagged account clear its own risk by completing the change — no
  admin dismiss. It needs **SSPR enabled** to work, and it's a **High-only** control (forcing
  resets on Medium would nag legitimate users). Pair it with the CA301 block: block the
  dangerous login, let the flagged account heal itself.
- **Entra is eventually consistent — almost nothing is instant.** CA changes, log ingestion, the
  compliance flag, risk remediation, confirm-compromised and SSPR all propagate on a delay
  (seconds to minutes). Verify the state and wait before deciding something is broken — half of
  "is this broken?" is really "has it propagated yet?"
- **An un-joined device logs on against a cached password, not Entra.** After a device leaves the
  Entra join, Windows validates the lock-screen password *offline* against the last cached hash — so
  an Entra password **reset** (which only takes effect online) is rejected locally while the browser
  signs in fine. With no reachable local account and no snapshot, recovering a locked-out un-joined
  box isn't worth it — **rebuild** rather than fight it.
- **A user joining interactively satisfies the MFA a device-credential enrolment can't.** Section 7's
  `0x8018002a` was CA002 blocking the headless device-credential token. Re-enrolling by signing in
  *as the user* at join time let them complete MFA themselves, so auto-MDM succeeded with CA002
  untouched — the fix for the Section 7 block was the **join method**, not the policy.
- **Eligible is the standing thing, not the privilege (PIM).** A "permanently eligible" PIM assignment
  grants no live admin — the role is off until the user activates it (MFA + justification), auto-expires,
  and self-deactivates. Assign *eligible* directly; never grant active and convert it, which opens a
  standing-admin window.
- **A role-assignable group can't be dynamic, and the flag is set-once.** Turning on "Entra roles can be
  assigned to this group" forces Assigned membership and can't be reversed — the same wall as the Section 2
  rule that a dynamic group can't hold a role, seen from the other side.
- **There's no universal "target" field in the audit log.** The same admin action emits several events
  across services (PIM, Core Directory, SSPR), and the target identity is present in some and absent in
  others — a PIM role op carries it, an admin password-reset doesn't. "who did it" is reliable; "who they
  did it *to*" is operation-dependent.
- **Correlate across tables on the object ID, not the name.** The admin's actions are in AuditLogs, the
  target's activity is in SigninLogs, and entities are keyed by immutable GUID (names change, GUIDs don't).
  Pivoting on the object ID across both tables is how you reconstruct who → what → whom; enrichment
  (`IdentityInfo` / a join) turns the GUIDs back into names.
- **Diagnostic settings don't backfill, and a dead log source stays green.** Audit forwarding was silently
  off for two weeks while sign-in logs flowed and every view looked healthy; re-enabling recovered nothing.
  Monitor log-source *health* (a scheduled `max(TimeGenerated) by Type` check), not just the logs — "is it
  broken?" includes "has it been ingesting at all?".

---

## Roadmap (next phases)

- **Auto-notify on the break-glass alert** — a playbook (Logic App) to email/Teams the
  admins when the Sentinel rule fires (the alert itself is built — see Section 8)
- **FIDO2 security key** for break-glass (independent of the daily admin's phone)
- **Automatic GUID→name enrichment** — replace the hardcoded `IdMap` (Section 15) with a `join` to
  **`IdentityInfo`** (UEBA / Entity behavior), so resolution is automatic and tenant-wide
- **Log-source health alert** — a scheduled rule that fires when a data source stops ingesting, so a
  broken forwarder (Section 15) can't go unnoticed again

*(Done since the first draft of this roadmap: **PIM** + **RBAC** scoped Helpdesk Admin for Mark Reed —
Section 14; **SSPR** — Section 12.)*
