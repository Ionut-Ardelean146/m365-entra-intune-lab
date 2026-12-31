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
- **Log-source health monitoring** — a scheduled "roll-call" KQL rule that alerts when an expected source
  (SigninLogs / AuditLogs) stops ingesting, closing the Section 15 blind spot; proven by a live
  benign-true-positive fire
- **SOAR — automated response** — a Sentinel **playbook** (Logic App) that auto-comments on the break-glass
  case via an **automation rule**, taken end-to-end through two separate permission layers and a 403, and
  proven on a live fresh sign-in
- **Phishing-resistant break-glass access (FIDO2 / passkey)** — a WebAuthn passkey registered for the
  emergency account and a passwordless, origin-bound sign-in proven end to end, with an honest account of
  what a *software* authenticator demonstrates (the mechanism) versus what only real hardware delivers
  (independence)
- **Automatic identity enrichment (UEBA / `IdentityInfo`)** — replacing a hand-typed GUID→name map with a
  live `arg_max` join to the `IdentityInfo` table, so cross-table investigations resolve every object ID to a
  current name (plus department, role, risk) automatically and tenant-wide

---

## Environment

| Component | Detail |
|---|---|
| Tenant | Westbridge Consulting (M365 trial) |
| Licensing | Microsoft Entra ID **P2** + Microsoft Intune **Plan 1** (trials), assigned via groups |
| Test endpoint | Windows 11 VM (VirtualBox) on a Linux host — Entra-joined + Intune-enrolled, owned by a standard user (`DESKTOP-PCGM7CO`, Mark Reed; re-enrolled in Section 13) |
| Admin model | `John Smith` (daily Global Admin) + `svc-ea01` (break-glass GA) |
| SIEM | Microsoft Sentinel on a Log Analytics workspace (`law-westbridge-lab`, UK South) |
| SOAR | `PB-Notify-BreakGlass` playbook (Logic App, Consumption) + `AR-Notify-BreakGlass` automation rule — auto-comments the break-glass case |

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
> **Built in Section 18:** a FIDO2 passkey is registered for break-glass and a passwordless
> sign-in proven — though the lab's *software* key demonstrates the mechanism, not the hardware
> independence (which needs a real offline key before the phone method can be removed).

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

A **playbook** (Logic App) to **auto-notify** when the rule fires — turning the alert into an
actioned response. **Built in Section 17**: the email route hit a no-mailbox wall (the tenant has
no Exchange Online), so it posts a comment onto the case instead — the same detection → automation
rule → playbook → action chain, just a different delivery channel. The Sentinel lab runs on the
free tier (10 GB/day); `rg-sentinel-lab` gets **torn down** once the write-up is done, to keep it
at zero cost.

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
UEBA**, which populates this automatically tenant-wide) and **`union`-ed** the two tables — stacking the rows
of both into one combined result — then sorted them into one chronological, readable timeline:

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

> **This is what a SIEM adds over the portal** — which can neither join tables nor resolve GUIDs. Pulling
> fragmented, ID-keyed telemetry into one named, readable timeline (GUID→name via a join; `IdentityInfo` in
> production) is the enrichment that makes the raw data *legible*. But legible is where the tooling stops and
> the analyst starts: deciding whether it's actually an attack, unblocking a false positive, and handling the
> novel cases no playbook covers is judgment work a SIEM can't hand over finished. The enrichment saves the
> analyst's time — it doesn't replace the analyst.

### Next step

Two follow-ups: replace the hardcoded `IdMap` with a real **`join` to `IdentityInfo`** (needs UEBA /
Entity behavior enabled) so GUID→name resolution is automatic and tenant-wide — **built in Section 19**; and add a **scheduled
health rule** that alerts when a log source stops ingesting — **built in Section 16** — so the gap this
section opened with can't go two weeks unnoticed again.

---

## 16. Log-source health alert — detecting a dead data source

Section 15 opened on a failure that nearly went unnoticed: audit-log forwarding was silently dead for two
weeks while every view stayed green. That section's closing lesson — *monitor log-source health, not just the
logs* — is the roadmap item this section builds: a scheduled rule that fires when an expected data source
stops ingesting, so a broken forwarder can't go two weeks unseen again.

> **Portal note:** same as Section 8 — the rule is authored in the **Defender portal** (Microsoft Sentinel →
> Configuration → Analytics), and the KQL was drafted and tested first in **Investigation & response →
> Hunting → Advanced hunting**.

### The "roll call" query

A normal detection rule looks for something *bad that happened*. This one looks for something *good that
stopped happening* — the **absence** of data. That flips the usual pattern: you can't query rows that were
never ingested, so you anchor on the sources you *expect* and check each one's most-recent timestamp against
a silence threshold.

```kql
let SilenceThreshold = 48h;
let ExpectedSources = datatable(TableName:string)
[
    "SigninLogs",
    "AuditLogs"
];
let ActualIngestion =
    union isfuzzy=true
        (SigninLogs | where TimeGenerated > ago(14d) | summarize LastSeen = max(TimeGenerated) | extend TableName = "SigninLogs"),
        (AuditLogs  | where TimeGenerated > ago(14d) | summarize LastSeen = max(TimeGenerated) | extend TableName = "AuditLogs");
ExpectedSources
| join kind=leftouter ActualIngestion on TableName
| extend SilentFor = now() - LastSeen
| where isnull(LastSeen) or SilentFor > SilenceThreshold
| project TableName, LastSeen, SilentForHours = round(SilentFor / 1h, 1)
```

The shape is a **register / roll call**: `ExpectedSources` is the class list (the sources that *should* report
in), `ActualIngestion` is who actually showed up (each table's last-seen time), and the `leftouter` join keeps
every expected source even when it has no data — so a source that never ingested comes back as
`isnull(LastSeen)` rather than dropping silently out of the results. The `where` keeps only the ones missing
entirely or quiet longer than the threshold; a healthy lab returns **zero rows**.

> **Why the `leftouter` join is the whole trick.** An *inner* join only returns sources that *have* data — the
> exact opposite of what you want. A source that stopped ingesting has no recent rows to join to, so an inner
> join would drop it and the rule would never fire. The `leftouter` join keeps the expected source on the left
> and lets the right side be null — and **null is the signal**.

### A real misstep, kept in — a false alarm from too tight a threshold

The first version set `SilenceThreshold = 24h`. It fired immediately: AuditLogs came back
`SilentForHours = 27.1` — last seen ~27 hours earlier. But nothing was broken; the lab had just been quiet
overnight (no admin changes = no audit events). That's a **false alarm from a threshold tuned tighter than the
environment's normal quiet period**, not a broken pipeline.

![Health query at 24h — AuditLogs flagged silent 27.1h (false alarm)](screenshots/102-health-kql-24h-auditlogs-silent.png)

Widening to `48h` returned zero rows — healthy at rest. The threshold has to sit *above* the longest normal gap
between events, or the rule keeps raising false alarms on perfectly normal quiet periods.

![Health query at 48h — zero rows, healthy at rest](screenshots/103-health-kql-48h-clean.png)

> **Threshold tuning is the whole game for an absence detector.** Too tight and it fires on normal quiet periods
> (weekends, overnight, a lab nobody touched); too loose and a genuinely dead source stays unflagged for days.
> 48h is right for this lab — long enough to clear an idle weekend, short enough to catch a real outage well
> inside the two-week gap that went unnoticed in Section 15. In a busy production tenant you'd tune per source:
> sign-in logs should never be quiet for an hour, audit logs can nap.

### The rule

A scheduled analytics rule wrapping that query:

- **Name:** `Log source stopped ingesting - health monitor`
- **Severity: Medium** — a blind spot in the SIEM is serious, but it's an availability / hygiene problem, not an
  active intrusion
- **MITRE ATT&CK: T1562 — Impair Defenses** (Defense Evasion), sub-technique **.008 Disable or Modify Cloud
  Logs** — because the *malicious* version of "a log source went quiet" is an attacker turning off logging to
  blind the defender
- **Schedule:** every **1 hour**, looking back **14 days** (long enough to establish each source's last-seen even
  after a gap)
- **Alert threshold:** fire when the query returns **more than 0** results — any silent source at all
- **Event grouping:** all results into **one** alert
- **Suppression:** **24 hours** — once it's told you a source is down, don't re-alert hourly while you fix it

![Rule — General: name, description, Medium severity, MITRE](screenshots/104-health-rule-general.png)
![Rule — Set rule logic: schedule, threshold, grouping, suppression](screenshots/105-health-rule-logic.png)

> **What I skipped, and why — Entity mapping and Custom details.** This rule has no account / host / IP entity to
> map (its "subject" is a *table name*, not a directory object), so entity mapping is left unconfigured — unlike
> the break-glass rule in Section 8, where the account *is* the entity. Custom details (surfacing
> `SilentForHours` / `TableName` on the alert) would be a nice touch and is noted as a future polish, but isn't
> load-bearing: the alert's job is "a source is down — go look", and the query results carry the which / how-long.

Validation passed and the rule was saved — it now sits alongside the Section 8 break-glass rule as the second
active analytics rule in the workspace (Medium / T1562 next to High / T1078).

![Review + create — validation passed](screenshots/106-health-rule-review.png)
![Analytics list — health monitor saved, two active rules](screenshots/107-health-rule-saved.png)

### The result — a live true positive

This rule didn't stay theoretical. On its own schedule it fired a real **Medium incident —
*"Log source stopped ingesting - health monitor"*** (Case 34, Dec 25) — because over the holidays the lab went
idle and AuditLogs crossed the 48h line (last event ~48.8h earlier). It did exactly its job: noticed a source
had gone quiet and opened a case, with no one watching.

> **True positive, but benign.** The alert is correct — AuditLogs genuinely crossed the silence threshold — but a
> lab left idle over the holidays going quiet is expected, not an attack. Disposition: a *benign* true positive,
> closed as expected activity. In production you'd suppress known-quiet windows (weekends, maintenance) so these
> stop firing, without blinding the rule to a real outage.

### Next step

A nice polish would be **Custom details** surfacing `TableName` and `SilentForHours` directly on the alert (so
an analyst sees *which* source and *how long* without opening the query), and extending `ExpectedSources` as
more connectors are added. Both are enhancements, not gaps — the control works as built.

---

## 17. Auto-notify playbook — turning the break-glass alert into an action (SOAR)

Section 8 built the break-glass **detection** and ended on the obvious next step: an alert nobody sees is only
half a control. This section builds the **response** half — a **playbook** that fires automatically when the
break-glass rule opens a case and posts an investigation note onto it, with no analyst in the loop. This is the
**SOAR** layer (Security Orchestration, Automation and Response) sitting on top of the SIEM: the rule
*detects*, the playbook *acts*.

It took two sittings and two *separate* permission problems to get working end to end — both kept in, because
the failures are where the real learning was.

> **The single most confusing thing, cleared up first: two portals, two jobs.** This feature lives in *both*
> Azure and Defender, and not knowing which is which is what made it feel impossible:
> - **Defender portal** (security.microsoft.com) = the **SOC brain** — detection rules, automation rules, cases.
>   *What do we watch for, and what happens when it fires.*
> - **Azure portal** (portal.azure.com) = the **plumbing** — the Logic App resource itself, and permissions
>   (IAM role assignments). *The machinery and the wiring.*
>
> Rule of thumb: **logic and alerts → Defender; resources and permissions → Azure.**

### The chain (what the finished thing does)

`svc-ea01 signs in → detection rule (Section 8) → case created → automation rule → playbook runs → comment posted on the case`

Five links. The detection rule already existed (Section 8); this section built the other four.

### The playbook — PB-Notify-BreakGlass

A **playbook is an Azure Logic App** — a trigger plus one or more actions. Created via **Defender → Microsoft
Sentinel → Configuration → Automation → Create → Playbook (with incident trigger)**, which drops a Consumption
Logic App into `rg-sentinel-lab` (UK South) and opens the **Logic app designer**:

- **Trigger:** *Microsoft Sentinel incident* (the legacy incident trigger) — "when a Sentinel incident fires,
  run this"
- **Action:** *Add comment to incident (V3)* — posts a comment onto the triggering incident, using the dynamic
  **Incident ARM ID** token and a fixed HTML message

![Playbook designer — trigger + Add comment action + the message](screenshots/108-playbook-designer-action-message.png)

> **What "Incident ARM ID" actually is, and why it's a token not a value.** An ARM ID is the full unique
> resource path of one object — here, `.../Microsoft.SecurityInsights/Incidents/<guid>`. The action needs to
> know *which* incident to comment on, and that's different every time the rule fires. The **Incident ARM ID**
> dynamic token is a placeholder: at runtime the trigger fills it with the real ID of whichever incident
> actually fired. So the one playbook correctly comments on incident #33 one day and #35 the next — you wire the
> token once, Sentinel substitutes the live value per run.

> **Why a comment and not an email — an honest licensing wall.** The original plan was to email (and maybe
> Teams) the admins. It couldn't be built: the tenant is licensed with only **Entra ID P2 + Intune** — there's
> **no Exchange Online, so no mailbox on any account**, and the Office 365 Outlook connector failed with
> `MailboxNotEnabledForRESTAPI`. Rather than buy a licence just for a demo, I pivoted the action to **"add
> comment to incident"** — which proves the *exact same* automation chain (rule → automation rule → playbook →
> action-on-the-case), with the notification landing *in* the case instead of an inbox. The mechanics are
> identical; only the delivery channel differs. Swapping the comment action for an email / Teams action later is
> a one-action change, not a rebuild.

### The automation rule — AR-Notify-BreakGlass (the pipe)

A playbook and a detection rule don't know about each other until an **automation rule** connects them: *when a
case matching this condition is created, run this playbook.*

> **A real snag, kept in — Standard vs Enhanced rule.** The automation-rule form opens on **Enhanced rules**
> (the newer, case-based, tenant-level type), and under Enhanced my playbook simply **did not appear** in the
> action picker. The reason: it uses the **legacy incident trigger**, which Enhanced / case rules don't surface.
> Flipping the **Rule type** radio at the top to **Standard rule** made it selectable. If a playbook you *know*
> exists won't show up, check the rule type before anything else.

- **Rule type:** Standard
- **Trigger:** When case (incident) is created
- **Condition:** Analytic rule name **Contains** `Break-glass account used - svc-ea01 sign-in`
- **Action:** Run Logic App playbook → `PB-Notify-BreakGlass`

![Automation rule — Standard type, condition set, but no playbook selectable yet](screenshots/109-automation-rule-standard-no-playbook.png)

### Permission problem #1 — Sentinel can't run the playbook (greyed out)

Even as a Standard rule, `PB-Notify-BreakGlass` showed up **greyed out**: *"Microsoft Sentinel does not have
explicit permissions to run it."* Sentinel runs playbooks through a **first-party service principal** — a built-in
non-human identity that Microsoft ships for Sentinel to act as (not a user, not one you create) — named **Azure
Security Insights**, and that principal needs an Azure RBAC role on the resource group holding the playbook.

Fixed in **Azure → rg-sentinel-lab → Access control (IAM) → Add role assignment**: granted **Microsoft Sentinel
Automation Contributor** to the **Azure Security Insights** app (object ID `31d7a4a7-…`), scoped to the resource
group.

![IAM — select the Azure Security Insights service principal](screenshots/110-iam-select-member.png)
![IAM — review + assign: Automation Contributor on rg-sentinel-lab](screenshots/111-iam-review-assign.png)

> **A trap worth naming — the wrong "Automation Contributor".** There are two similarly named roles:
> **Automation Contributor** (that's *Azure Automation* — the wrong product) and **Microsoft Sentinel Automation
> Contributor** (category: Security — the right one). Searching "sentinel auto" disambiguates. Granting the wrong
> one looks successful and fixes nothing.

With the role assigned, the playbook became selectable and the rule was created (Order 1).

![Automation rule — PB-Notify-BreakGlass now selectable and wired](screenshots/112-automation-rule-playbook-selected.png)

### First end-to-end run — detection and wiring work, but the comment fails (403)

With everything wired, the break-glass case **#33** was created by the detection rule exactly as designed — the
full detection half of the chain working untouched.

![Case 33 — break-glass sign-in, svc-ea01 as the entity](screenshots/113-case33-overview.png)

But its **Comments** tab was empty — the automation rule *had* fired the playbook (so that link worked), yet the
comment never landed.

![Case 33 — no comments yet (the automation fired, but the action failed)](screenshots/114-case33-comments-empty.png)

The playbook's **Overview** confirmed it: *Runs last 24 hours: 0 successful, 1 failed.* The trigger and
automation-rule links were fine; something *inside* the run broke.

![Playbook overview — 1 failed run](screenshots/115-playbook-overview-run-failed.png)

**Run history → the failed run** isolated it to the last step: the trigger succeeded (green), but **Add comment
to incident (V3)** failed with **403 Forbidden** ("Unable to initialize operation"). The Incident ARM ID had
resolved correctly and the message was right — so the *wiring* was sound; this was the **connection's own
permission** failing.

![Failed run — Add comment step 403 Forbidden](screenshots/116-run-failed-add-comment-forbidden.png)

> **Two different permission layers — don't confuse them.** Problem #1 was *can Sentinel invoke the playbook at
> all* (fixed with the IAM role on the service principal). Problem #2 is *can the playbook's own connection write
> to Sentinel* — a **separate** credential the "Add comment" action authenticates with. The automation rule ran
> the playbook fine (#1 solved); the action inside it was forbidden (#2). Same word — "permission" — two
> completely different identities.

### Permission problem #2 — the connection had no real token

The confusing part: the connection *said* it was connected (to `azuresentinel-PB-Notify-BreakGlass`). The catch
is that this connection was **created by the playbook's ARM template at deploy time and never actually signed
in** — the "authorize after deployment" step had been skipped. So the green "Connected" label was misleading:
the connection object existed, but there was **no real token behind it** → every call returned 403.

The fix is a first genuine sign-in. In the action's **Change connection → Add new → OAuth → Sign in as John
Smith** (an Owner on the resource group), which stamps a real, authorized token onto the connection:

![Connection re-authorized — now signed in as John Smith](screenshots/117-playbook-connection-johnsmith-fixed.png)

> **Why "re-authorizing as the same user" isn't a no-op.** It feels pointless to re-auth as John when John was
> supposedly already the connection's identity — but he wasn't. A template-created connection carries no
> interactive token; it's a shell. This was the *first* real sign-in, which is why it turned a 403 into a 200.
> The lesson: a green "Connected" status only means the connection *object* exists, not that it holds a valid
> credential — if a connector 403s right after a template deployment, re-authorize it before assuming anything
> deeper is wrong.

### Proof, done right — Resubmit, not Run

The correct way to re-test a fixed playbook is **Resubmit** on the original failed run (Run history → the failed
run → Resubmit) — it **replays the run with the real incident data**, so the Add comment action gets a genuine
Incident ARM ID.

> **Don't test it with the "Run" button.** A manual *Run* starts the playbook with **no incident attached**
> (there's nothing to trigger it), so the Incident ARM ID is empty and the Add comment action fails with
> **400 BadRequest** — a red herring that looks like a new bug but just means "no incident to comment on".
> Resubmit replays a real past trigger; Run fires a contextless one. Use Resubmit.

After the connection fix, the resubmitted run came back **green** — the Add comment step finally succeeded…

![Resubmitted run — Add comment step green (success)](screenshots/118-run-resubmit-success.png)

…and the comment(s) landed on **Case 33** (two, from two resubmits): *"⚠ Automated alert — break-glass account
used…"*, authored by **Playbook-PB-Notify-BreakGlass**.

![Case 33 — auto-comments posted by the playbook](screenshots/119-case33-comments-posted.png)

### The real end-to-end test — a fresh sign-in, untouched

Resubmit proves the playbook + connection; but the cleanest proof is a *brand-new* sign-in with nothing touched
afterwards. Signing `svc-ea01` into office.com created a **new** break-glass case — **#35** — all on its own.

> **The detection keys off the account, not the app.** The rule watches for `svc-ea01` in **SigninLogs** — *any*
> sign-in by that account, from office.com, the Azure portal, anywhere. (Separately, Microsoft's mandatory
> **admin-portal** MFA only applies to admin portals like portal.azure.com, which is why an office.com sign-in
> goes straight through — a point first noted in Section 3. That's about *where MFA is enforced*, not *what the
> detection sees*.)

![Unified Cases list — fresh break-glass case #35, plus the health-monitor case #34](screenshots/120-cases-list-case35-fresh.png)

About a minute later the playbook fired automatically and posted its comment on Case #35 — **no resubmit, no
manual step, nobody watching.** The full chain, proven live.

![Case 35 — comment auto-posted by the playbook, end to end](screenshots/121-case35-comment-auto-posted.png)

> **This is the SOAR payoff.** Detection alone tells you *after the fact, if you happen to look*. Detection +
> automated response means the moment the emergency account is used, the case is already annotated with what
> happened and what to check — before any human opens it. Swap the comment action for email / Teams (once a
> mailbox exists) and the same chain pages an on-call analyst. The orchestration is the point; the delivery
> channel is a detail.

### Next step

With a mailbox (an Exchange Online licence, or a Teams incoming webhook), add an email / Teams action alongside
the comment — a one-action change on the same proven chain. The two remaining roadmap items are **FIDO2 for
break-glass** (built in Section 18) and **automatic `IdentityInfo` / UEBA enrichment** (Section 15).

---

## 18. FIDO2 phishing-resistant key for break-glass

Section 3 built the break-glass account to standard but flagged one open compromise: Microsoft's
mandatory admin MFA means `svc-ea01` carries a registered strong method — and in the lab that method
lived **on the same phone as the daily admin** (John Smith). One lost or compromised phone would take
out both the daily admin *and* the emergency account, defeating the whole point of a break-glass. The
Section 3 roadmap named the fix: a dedicated **FIDO2** key, independent of the daily admin's device.
This section builds and proves the mechanism — and is deliberate about what it does *not* achieve
without real hardware.

### Why FIDO2 for this account specifically

Two properties, both of which matter most on the single most powerful account in the tenant:

- **Phishing-resistance.** WebAuthn binds the credential to the real relying-party origin
  (`login.microsoft.com`) in the cryptography itself. A lookalike phishing page on another origin
  can't make the key respond — the browser compares origins and refuses, with no human judgment
  involved. A TOTP code or an Authenticator push has no such binding and *can* be relayed by an
  attacker-in-the-middle.
- **Independence.** A separate authenticator that isn't the daily admin's phone — so one compromised
  device can't take out both accounts.

> **MITRE ATT&CK.** This hardens the break-glass account against **T1078 — Valid Accounts** (the same
> technique the Section 8 detection watches for). It also defeats **phishing-based credential relay** — the
> AiTM-proxy flavour of **T1557 — Adversary-in-the-Middle** (a *technique*, under the Credential Access /
> Collection tactics; formerly "Man-in-the-Middle") — because the origin binding stops a lookalike page
> replaying a login that TOTP or push would hand over. It does **not** cover the network-positioning forms
> of T1557 (ARP/LLMNR/DHCP poisoning, Evil Twin Wi-Fi); the phishing relay is the part FIDO2 answers.

### The lab substitution — a software authenticator, stated honestly

Buying a hardware key for a throwaway trial tenant isn't worth it, so the mechanism is demonstrated
with a **software FIDO2 authenticator** — the WebAuthn **virtual authenticator** built into Chromium
DevTools (used here in Brave). It performs the full, real WebAuthn ceremony — it generates a genuine
keypair and signs the real challenge; the *only* thing it lacks versus a hardware key is a secure
element holding the private key.

> **What's genuine and what's simulated.** The registration and sign-in *mechanics* are identical to a
> hardware key. What's simulated is the **hardware isolation** — the private key lives in browser
> memory, not an offline device. So this section proves the *passkey mechanism* end to end; it does
> **not** deliver the *independence* the roadmap asked for. That gap is made explicit at the end.

### Enable Passkey (FIDO2) in the Authentication methods policy

Passkeys are turned on per-method in **Entra → Protection → Authentication methods → Policies → Passkey
(FIDO2)**. The trial tenant had the method **already enabled for All users**, with the **Default passkey
profile** shipping permissive out of the box: **Enforce attestation = No**, **Key restrictions = No**,
passkey types **Device-bound + Synced**.

![Passkey (FIDO2) Default profile — permissive: attestation off, no key restrictions](screenshots/122-passkey-fido2-profile-permissive.png)

Enabling the method grants nobody anything — it only makes passkey registration *available*; a user has
a passkey only once they register one. So "All users" is not a weakening, and scoping to the single
break-glass account isn't even possible here (the policy targets groups or all users, and `svc-ea01` is
in zero groups by design).

> **Attestation is the authenticator proving *what it is*.** During registration a real key signs a
> statement carrying its **AAGUID** (make/model), chained to a trusted root in the FIDO Metadata
> Service. With **Enforce attestation = On**, Entra rejects any authenticator it can't verify — which
> includes a software one, since it carries no trusted attestation. The lab therefore needs attestation
> **off**. The production posture is the opposite: attestation **on** plus an **AAGUID allowlist** (key
> restrictions), so only approved company-issued hardware models can register and users can't enrol
> random consumer passkeys.

> **Honest finding.** The tenant shipped this profile **permissive by default** (any authenticator,
> software included). Convenient for the lab, but exactly the setting you'd *harden* in production.

### The virtual authenticator, and the two settings that broke it

The virtual authenticator is configured in **DevTools → WebAuthn → Enable virtual authenticator
environment**, then an authenticator with **Protocol ctap2**, **Supports resident keys** and **Supports
user verification** both on (passkeys are discoverable credentials, and Entra requires user verification
for passwordless).

![Brave DevTools — virtual authenticator (ctap2, usb, resident keys, user verification)](screenshots/123-brave-devtools-virtual-authenticator.png)

Getting it accepted took two corrections, both kept in:

> **Misstep 1 — device emulation silently breaks WebAuthn.** DevTools' **Device Mode** (the phone-icon
> toolbar — also called device or mobile emulation; one feature, two names) spoofs a mobile browser:
> User-Agent, screen, touch. Entra's passkey registration pre-checks those reported signals to decide
> whether to offer passkeys, and under the faked mobile profile it refused with *"This browser or device
> does not support passkeys"* — even though the real browser supports them. Turning Device Mode **off**
> let the real desktop identity through and the pre-check passed. It's a *separate* feature from the
> **virtual authenticator** (DevTools → WebAuthn), which stays **on** throughout — device emulation was
> only ever *blocking* the flow; the virtual key is what *answers* it once it runs. Conflating the two is
> easy.

![Registration refused — "This browser or device does not support passkeys" (caused by device emulation)](screenshots/124-passkey-not-registered-misstep.png)

> **Misstep 2 — the authenticator transport must match the ceremony.** Entra's passkey registration
> drives a **cross-platform** ("insert your security key and touch it") WebAuthn ceremony. A virtual
> authenticator set to **internal** (platform) transport isn't eligible for that request, so DevTools
> never auto-fills it and the browser just waits for real hardware. Setting the virtual transport to
> **usb** (cross-platform) matched the ceremony and the key answered instantly. The general lesson: the
> emulated transport has to match what the relying party asks for, or the virtual key is silently not
> offered.

> **Lab-handling note.** The virtual authenticator and any credential it holds live **only in DevTools
> memory** — close DevTools and both are gone. So registration and the sign-in test have to run
> back-to-back in one DevTools session.

### Register the passkey as `svc-ea01`

Signed into **My Security info** (`mysignins.microsoft.com`) as `svc-ea01` in a clean Private window (to
avoid an SSO collision with the daily admin's session), then **Add sign-in method → Passkey**. The
virtual authenticator completed the ceremony with no physical touch.

> **The current dependency gates its own replacement.** Registering the new method required satisfying
> MFA first — using the **existing phone method** that this whole exercise is meant to retire. That's
> expected, and it's a neat illustration of the chicken-and-egg: you can't register the independent
> factor without the dependent one you're trying to remove. The phone method stays for now (see the
> limitation at the end).

The credential landed, proven in two places at once: **Security info** lists it as **Passkey (Device
bound)**, and the DevTools **Credentials** table shows the matching credential bound to **RP ID
`login.microsoft.com`**, resident, signature count 1.

![Passkey registered — Security info "Passkey (Device bound)" plus the DevTools credential on login.microsoft.com](screenshots/125-passkey-credential-registered.png)

> **The RP ID *is* the phishing-resistance, made concrete.** That `login.microsoft.com` binding on the
> credential is why a lookalike origin can never use it — the key will only answer the exact origin it
> was registered to.

> **A bonus the lab landed by accident — the right *type*.** Entra classified the credential as
> **Device-bound**, not Synced. Device-bound is the *production-ideal* type for a break-glass account
> (the key can't sync off to a consumer cloud) — so even though the hardware is simulated, the passkey
> *type* is the correct one for this use case.

### Prove a passwordless sign-in

Signed `svc-ea01` out, then back in via **Sign-in options → Face, fingerprint, PIN or security key** —
**no password entered**. The virtual authenticator answered the WebAuthn `get()` and the sign-in
completed.

![Passwordless sign-in — the "Face, fingerprint, PIN or security key" challenge, no password](screenshots/126-passwordless-signin-prompt.png)

The proof is the **signature counter**: the credential's count went from 1 at registration to **2**
after this sign-in. Each use of a FIDO2 key bumps a monotonic counter — a clone-detection mechanism (a
relying party that ever sees the counter run backwards knows the key was duplicated). The increment is
direct, authenticator-side cryptographic evidence that *this* key performed *this* sign-in — and the
account landed in a successful session with no password ever typed.

![Signed in with no password — a successful sign-in in Recent activity, and the credential's signature count now 2](screenshots/127-passwordless-signin-success.png)

> **The authenticator-side proof beat the tenant-side one.** The Entra sign-in log's Authentication
> details would normally corroborate the method, but it didn't cooperate: the rows available read
> *"MFA requirement satisfied by claim in the token"* — i.e. SSO **token reuse**, where the fresh passkey
> auth stamps the MFA claim into a token that later sign-ins just ride — and the one genuinely fresh
> assertion hadn't **enriched** yet (the same ingestion lag seen throughout this lab). The lesson: the
> **signature counter** is more direct proof of a passkey assertion than a lagging, SSO-muddied
> sign-in-log field — read the authenticator, not just the tenant log.

> **A free re-test of Sections 8 and 17.** Every `svc-ea01` sign-in here — the registration login and
> the passwordless test — is itself a break-glass sign-in, so each one trips the Section 8 detection rule
> and the Section 17 auto-notify playbook. The alerting fired exactly as built, with no extra work.

### The honest limitation — what this does *not* achieve

This is the part that matters most for a break-glass control:

> **Independence was demonstrated, not delivered.** The whole goal was to free break-glass from the
> daily admin's phone. But the virtual passkey is **ephemeral** — it dies when DevTools closes — so the
> **phone/TOTP method cannot be removed**: delete it, close DevTools, and the account would have *no
> working method left* and be locked out. True independence requires a **real, offline hardware key**,
> registered the same way, *after which* the phone dependency can finally be removed. The lab proves the
> mechanism works; it does not harden the account.

> **The registered passkey becomes a dead credential.** Because the private key only ever existed in
> DevTools memory, once DevTools closes the "Passkey (Device bound)" entry on `svc-ea01` is permanently
> unusable. Leaving a dead FIDO2 method on the most powerful account is a hygiene risk (someone might
> later trust it and remove the phone method → lockout), so it is removed from Security info once the
> evidence is captured — or kept only with a loud note that it's a non-functional lab artifact.

![Removing the dead virtual passkey from svc-ea01's sign-in methods — back to password + Authenticator](screenshots/128-passkey-deleted-cleanup.png)

**The production path, stated plainly:** register a dedicated physical FIDO2 key (e.g. a named hardware
model) to `svc-ea01`, kept offline and separate from the daily admin's devices; **then** remove the
phone method so the account depends only on the hardware key; and tighten the Authentication methods
profile to **Enforce attestation = On** with an **AAGUID allowlist** so only that approved model can
register.

### Next step

The last remaining roadmap item: replacing the Section 15 hardcoded `IdMap` with a live **`join` to
`IdentityInfo`** (UEBA / Entity behavior), so GUID→name resolution is automatic and tenant-wide. UEBA is
enabled and `IdentityInfo` is populating — built in Section 19.

---

## 19. Automatic identity enrichment — replacing the hardcoded IdMap with `IdentityInfo` (UEBA)

Section 15 reconstructed "who did what to whom" across **AuditLogs** and **SigninLogs**, but it cheated the
last mile: it resolved object IDs (GUIDs) to names with a **hardcoded `datatable` (`IdMap`)** — three names
typed by hand. That works for a known trio in one incident; it doesn't scale. This section replaces it with a
**live `join` to the `IdentityInfo` table**, populated by **UEBA (User and Entity Behavior Analytics)**, so
GUID→name resolution is automatic, current, and tenant-wide.

### Why the hardcoded map had to go

Entra keys everything by **immutable object ID** — names and UPNs change, GUIDs don't, so an audit trail
survives a rename. But a GUID is meaningless to a human, and a hand-typed map breaks the moment:

- a new user appears whose GUID you never typed → they show as a raw GUID,
- someone's name changes → the map is stale,
- you reuse the query for another incident → you rewrite the map.

`IdentityInfo` fixes all three: it's a self-maintaining directory mirror Sentinel keeps in the workspace.

### Enabling UEBA

`IdentityInfo` only exists once UEBA is turned on. In the Defender portal: **Setup & configuration →
Settings → Microsoft Sentinel → UEBA** → select the workspace, **Turn on UEBA**, and enable the **Microsoft
Entra ID directory sync** (the part that actually builds `IdentityInfo`). Active Directory sync stays off —
this tenant is cloud-only, no on-prem AD.

![UEBA enabled — Microsoft Entra ID directory sync on, Active Directory off](screenshots/129-ueba-enabled-entra-sync.png)

> **Concept — directory sync vs data sources.** UEBA has two halves. The **directory sync** (step 1) pulls the
> identity roster into `IdentityInfo` — that's the only part the GUID→name join needs. The **data-source
> connectors** (step 2) feed the behavioural-anomaly engine. They're independent; this section uses only the
> directory sync.

> **Honest note — population lags and isn't a complete roster on day one.** `IdentityInfo` populated over
> several hours, and the first pass favoured identities with activity: five of the seven lab users appeared
> first, while the two with essentially no sign-ins (Sarah Bennett, Tom Harris) hadn't synced yet. It's not an
> instant, complete directory dump — size your expectations, and your look-back, to the sync delay.

### What `IdentityInfo` actually holds

Queried in **Advanced hunting** (in the Defender portal you read this table there, not on the Logs page), it's
far more than a name map — each identity carries object ID, UPN, department, manager, group membership,
assigned roles, even a risk score:

![IdentityInfo — an attribute-rich identity record (David Clarke: Finance, SG-Finance, risk-scored, sourced from UEBA)](screenshots/130-identityinfo-populated-attributes.png)

> **This is the real payoff — logs become reasoning-capable, not just readable.** Because `IdentityInfo`
> carries `Department`, `AssignedRoles`, `RiskScore`, you can write detections that reason about *who someone
> is* — "a **Finance** user with a risky sign-in", "a **Global Administrator** signing in from a new country" —
> which a hand-typed name list can't express at all.

### The lookup — dedup with `arg_max`

One wrinkle: `IdentityInfo` keeps **multiple snapshots per identity** over time, so a raw join fans out
duplicate rows. `summarize arg_max(TimeGenerated, …) by AccountObjectId` keeps only the **latest snapshot per
object ID**, collapsing the table to one clean row per user:

![arg_max lookup — one current row per identity (GUID → name, UPN, department)](screenshots/131-identityinfo-argmax-lookup.png)

That five-row result is the live replacement for the Section 15 `IdMap`.

### The rewrite — swap the map for the join

The Section 15 query changes in exactly two places:

- `let IdMap = datatable(MapId, MapName)[ …hand-typed GUIDs… ]` becomes
  `let IdLookup = IdentityInfo | summarize arg_max(TimeGenerated, AccountDisplayName) by AccountObjectId;`
- the join key flips from `MapId` to `AccountObjectId`.

Run against the `AuditLogs` + `SigninLogs` union, it reproduces the Section 15 timeline with **zero hardcoded
IDs** — Mark Reed's PIM activity and the password resets resolve to names automatically via the live join, and
David Clarke's blocked sign-ins carry Entra's own per-row reason:

![Enriched cross-table timeline — names resolved by the IdentityInfo join, reasons from ResultDescription](screenshots/132-enriched-timeline-identityinfo-join.png)

> **A real misstep, kept in — don't invent the reason; read the log's own.** The first version labelled every
> non-zero `ResultType` as "Blocked by CA", which is wrong: only **53003** is a Conditional Access block.
> `50053` is smart lockout, `50057` an account disable, `50074` an MFA prompt, `50140` a "Keep me signed in"
> interrupt. Entra already carries the true per-row reason in **`ResultDescription`** — surfacing that instead
> of a hand-written label both fixes the accuracy and restores the Section 11 lesson that the error code tells
> you *which* defense fired.

> **What the reconstructed story shows — and a caution.** David Clarke's blocks read across days as a cluster
> of different codes: `50140` interrupts, then `50053` lockout (the retries themselves tripped it), `50057`
> disable (Defender's Section 11 attack-disruption), `53003` CA blocks. That volume is **client
> re-authentication retries during the Section 11 cascade**, not dozens of manual logins — the variety of codes
> is the giveaway. And a join doesn't mean dump everything: the unscoped 30-day version returned a 243-row
> firehose, so you still scope to the operations and window that matter.

> **Honest limit of the enrichment.** It resolves real users and honestly shows nothing for non-users — a
> null/system target (`00000000-…`) or an event with no target (the Section 15 admin `ResetPassword`, which
> carries an empty target) correctly stays unresolved rather than being faked. The join makes identities
> legible; it doesn't manufacture data the log never carried.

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
- **Detect *absence* by anchoring on expected sources — the `leftouter` join is the trick.** You can't query
  rows that never arrived, so you list the sources you *expect* and `leftouter`-join actual ingestion; a dead
  source has nothing to join to, comes back `null`, and **null is the signal**. An inner join returns only
  sources that *have* data — the exact opposite of what a health rule needs.
- **Threshold tuning is the whole game for an absence detector.** Too tight fires on normal quiet periods
  (overnight, weekends); too loose lets a dead source sit unflagged. Set the silence threshold *above* the
  longest normal gap between events — at 24h it flagged a harmless overnight quiet period, so 48h was the right
  setting and ran clean. Tune per source in production (sign-in logs: minutes; audit logs: hours).
- **SOAR lives in two portals — logic in Defender, plumbing in Azure.** Detection rules, automation rules and
  cases are authored in the **Defender** portal; the playbook (Logic App) resource and its permissions (IAM) are
  in **Azure**. The split is what makes the feature feel impossible until you name it.
- **A playbook is a Logic App; an automation rule is the pipe that fires it.** The detection rule and the
  playbook don't know about each other — the automation rule connects "a case like *this* was created" to "run
  *that* playbook." Three separate objects, one chain.
- **An incident-triggered playbook needs a *Standard* automation rule.** The newer **Enhanced** (case-based)
  rules don't surface a legacy incident-trigger playbook — it just won't appear in the picker. Flip Rule type to
  **Standard** before assuming the playbook is broken.
- **Sentinel runs playbooks as a service principal — grant it a role.** A playbook greyed out with "Sentinel
  does not have explicit permissions to run it" means the **Azure Security Insights** first-party principal needs
  **Microsoft Sentinel Automation Contributor** on the playbook's resource group. Mind the near-identical decoy
  role **Automation Contributor** (that's *Azure Automation* — wrong product).
- **Two different "permissions" can both block a playbook.** One: *can Sentinel invoke the playbook* (the service
  principal's RBAC role). Two: *can the playbook's own connection write back* (the connector's token). The rule
  can fire the playbook fine while the action inside it is still forbidden — same word, two identities.
- **A template-created connection has no real token — "Connected" can lie.** A connection provisioned by an ARM
  template but never interactively signed in shows green yet 403s on every call. The fix is a first genuine
  sign-in (re-authorize), even "as the same user" — the shell had no credential to begin with.
- **Resubmit, not Run, to test an incident-triggered playbook.** A manual *Run* has no incident attached, so the
  Incident ARM ID is empty and the action fails **400 BadRequest** — a red herring. **Resubmit** replays a real
  past trigger *with* its incident; that's the only valid retest.
- **No Exchange Online = no mailbox = no email connector.** An Entra P2 + Intune tenant has no mailbox, so the
  Office 365 Outlook action fails with `MailboxNotEnabledForRESTAPI`. The automation chain is identical whatever
  the final action, so proving it with an *add-comment* action is just as valid — the delivery channel is the
  last, swappable link.
- **FIDO2 is phishing-resistant because the credential is bound to the origin.** WebAuthn ties the key to
  `login.microsoft.com` in the cryptography, so a lookalike page can't relay it — unlike TOTP or push,
  which an attacker-in-the-middle can. It's the right second factor for the highest-value account —
  defeating the **phishing-relay** flavour of T1557 (Adversary-in-the-Middle), though not its
  network-positioning sub-techniques like ARP poisoning or Evil Twin.
- **A software authenticator proves the passkey mechanism, not the hardware independence.** A DevTools
  virtual authenticator runs the full real WebAuthn ceremony, but the private key lives in browser
  memory — so it demonstrates registration and passwordless sign-in, while real independence needs an
  offline hardware key.
- **Entra's passkey registration drives a cross-platform ceremony — match the transport.** A virtual
  authenticator set to *internal* isn't offered; it must be *usb* (cross-platform) to answer the "insert
  your security key" request. And DevTools **Device Mode** (device/mobile emulation) silently breaks the
  passkey pre-check ("browser does not support passkeys") by faking a mobile browser — turn it off; it's
  separate from the virtual authenticator, which stays on.
- **The signature counter is the cleanest proof a passkey was used.** It increments on every assertion
  (clone detection), so authenticator-side it's more direct evidence than a lagging, SSO-muddied
  sign-in-log field — "MFA satisfied by claim in the token" means token reuse, not a fresh assertion.
- **A virtual-key break-glass passkey can't replace the phone method.** The ephemeral key dies with the
  DevTools session, so removing the existing TOTP method would lock the account out. Independence needs
  real hardware registered first; until then the phone dependency stays, and the dead virtual credential
  is removed as a hygiene step.
- **Logs identify people by immutable GUID; a live join makes them legible.** Entra keys everything by object
  ID (names change, GUIDs don't). A `join` to the UEBA-populated `IdentityInfo` table resolves GUID→current
  name automatically — no hand-typed map, works for any user and any incident — and it carries
  department/role/risk, so detections can reason about *who* someone is, not just name them.
- **`IdentityInfo` keeps multiple snapshots per identity — dedup with `arg_max`.** A raw join fans out
  duplicate rows; `summarize arg_max(TimeGenerated, …) by AccountObjectId` keeps the latest snapshot, one
  clean row per identity.
- **UEBA's first population lags and isn't a complete roster.** It filled over hours and favoured identities
  with activity (5 of 7 lab users first; the two inactive accounts hadn't synced). Not an instant full
  directory dump — size the look-back to the sync delay.
- **Surface the log's own `ResultDescription`; don't invent the reason.** Blanket-labelling every non-zero
  `ResultType` as "Blocked by CA" is wrong — only 53003 is CA; 50053 is lockout, 50057 disable, 50074 MFA,
  50140 a "Keep me signed in" interrupt. Entra's `ResultDescription` carries the true per-row reason (and
  restores the Section 11 point that the error code tells you *which* defense fired).
- **Enrichment resolves real users and honestly shows nothing for non-users.** A null/system target
  (`00000000-…`) or an event with no target (the admin password-reset) correctly stays unresolved rather than
  being faked — the join makes data legible, it doesn't manufacture it.
- **A join doesn't mean dump everything.** The unscoped 30-day version returned a 243-row firehose dominated
  by client retry noise; enrichment makes logs readable, but you still scope to the operations and window that
  matter.

---

## Closing

Nineteen sections on, the lab has gone from an empty trial tenant to a cloud identity-and-security stack that
defends itself end to end: identity and dynamic groups, a layered Conditional Access baseline, Intune
enrolment and compliance gating, a full risk-based incident with its remediation, SSPR, PIM-scoped
least-privilege admin, a SIEM pipeline with scheduled detections and a log-source health monitor, an
automated (SOAR) response playbook, a phishing-resistant FIDO2 key for break-glass, and automatic identity
enrichment off UEBA. The missteps are left in on purpose — the enrolment MFA block, the admin self-lockouts,
the "Blocked by CA" mislabel, the dead virtual passkey — because the recovery is where most of the learning
actually happened.

One capability is scoped but deliberately not built: wiring the break-glass playbook to actually **send** an
email or Teams message. This tenant has no Exchange mailbox (Entra P2 + Intune, no Office 365), so the Outlook
action can't bind, and a Teams incoming webhook is the alternative. The automation chain itself is already
proven end to end in Section 17 — the playbook triggers, authenticates, and writes back to the incident — so
the delivery channel is the last, swappable link rather than a missing mechanism. With the Azure trial winding
down, standing up a mailbox or webhook before it lapses is unlikely; if it doesn't happen here it's a short
piece of follow-up study rather than anything this lab left unresolved.

That's the stopping point — a working, defensible tenant with its detection, response, and recovery paths all
demonstrated, and the one unbuilt piece flagged honestly as a delivery detail, not a gap in the design.
