# MSP Security Audit

A free, **read-only** PowerShell security audit for Windows endpoints and servers. You can run it with a single line from any PowerShell prompt, RMM script runner, or remote session.

It looks for exploitable misconfigurations, signs of compromise, persistence, account problems, and unauthorized remote-access tools. Results come back as **High / Medium / Low / Info / Pass**, along with an HTML report and a JSON file.

> **Nothing on the machine is changed, and no data leaves the machine.** Reports are written locally to `C:\ProgramData\MSPSecAudit`.

---

## Quick start

Open PowerShell **as Administrator** and run:

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://raw.githubusercontent.com/YOUR-ORG/msp-security-audit/main/Invoke-MSPSecurityAudit.ps1 | iex
```

### With options

`iex` can't take parameters, so to pass options load the script as a script block:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/YOUR-ORG/msp-security-audit/main/Invoke-MSPSecurityAudit.ps1))) -Checks Accounts,Events,Persistence -Days 14
```

### Common examples

| Goal | Parameters |
|---|---|
| Quick threat hunt | `-Checks Events,Persistence,Network -Days 3` |
| Hardening review | `-Checks System,Hardening` |
| Account review | `-Checks Accounts,ActiveDirectory -InactiveDays 60` |
| Ignore your own RMM | `-AllowedRemoteTools 'ScreenConnect','NinjaOne'` |
| RMM monitor with exit code | `-SetExitCode -NoReport` (run as a .ps1 file) |
| Get objects back | `-PassThru` |

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `-Checks` | `All` | `System`, `Hardening`, `Accounts`, `Persistence`, `Events`, `Network`, `RemoteAccess`, `ActiveDirectory` |
| `-Days` | `7` | How many days of event logs to review |
| `-InactiveDays` | `90` | Accounts with no logon in this many days count as stale |
| `-AllowedRemoteTools` | none | Remote tools you've authorized. These show as Pass instead of being flagged. Use the names as they appear in the report |
| `-OutputPath` | `C:\ProgramData\MSPSecAudit` | Where the HTML and JSON reports go |
| `-NoReport` | off | Skip writing report files |
| `-PassThru` | off | Return findings as PowerShell objects |
| `-SetExitCode` | off | Exit `2` if any High, `1` if any Medium, otherwise `0`. **Only use this when running the script as a file**, because it closes an interactive session |

## What it checks

| Category | Checks |
|---|---|
| **System** | OS end-of-support, days since last patch, pending reboot, uptime |
| **Hardening** | SMBv1, SMB signing, LLMNR, NetBIOS, WDigest cleartext creds, LSA protection (RunAsPPL), Credential Guard, NTLMv1, Defender real-time/tamper/signatures/**exclusions**, firewall profiles, RDP + NLA, UAC, BitLocker, Secure Boot, LAPS, Print Spooler on servers/DCs, PowerShell v2, script block logging, AutoRun |
| **Accounts** | Guest enabled, built-in Administrator enabled, accounts without passwords, non-expiring passwords, stale accounts, `$`-suffixed and logon-screen-hidden backdoor accounts, local Administrators and Remote Desktop Users membership |
| **Persistence** | Run/RunOnce keys (all loaded user hives), startup folders, non-Microsoft scheduled tasks (suspicious and recently created), services (suspicious paths, unquoted paths, unsigned binaries), WMI event subscriptions, IFEO debuggers / sticky-keys backdoor, replaced accessibility binaries, SilentProcessExit, Winlogon Shell/Userinit, AppInit_DLLs, non-default LSA packages |
| **Events** | Brute force and password spraying, failed logons from public IPs, RDP logons (including from public IPs), lockouts, new accounts, privileged group changes, Security/System log clearing, new services (including PsExec-style), suspicious scheduled task registration, Defender detections / disablement / exclusion changes, PowerShell script blocks flagged as suspicious |
| **Network** | Listening ports, risky cleartext services, LOLBins (powershell, rundll32, mshta…) talking to public IPs, hosts-file hijacks of security/update domains, user proxy/PAC settings, shares writable by Everyone |
| **RemoteAccess** | ~30 remote/RMM tools: AnyDesk, TeamViewer, ScreenConnect, Splashtop, RustDesk, NetSupport, MeshAgent, SimpleHelp, ngrok, cloudflared, Atera, NinjaOne, N-able, Kaseya, Datto, and more |
| **ActiveDirectory** | Runs only where the AD module exists. Stale users, PASSWD_NOTREQD, AS-REP roastable, Kerberoastable (privileged flagged High), krbtgt password age, Domain/Enterprise/Schema Admins membership, password length and lockout policy |

## Severity guide

| Severity | Meaning |
|---|---|
| **High** | Likely compromise indicator, or a directly exploitable weakness. Look at it today. |
| **Medium** | Real risk that should be fixed soon, or activity that needs checking. |
| **Low** | Hardening gap or hygiene item. |
| **Info** | Inventory/context. No action needed by itself. |
| **Pass** | Check passed. |

Findings are leads, not verdicts. Legitimate software sometimes trips a check (an admin script with an encoded command, for example). Always confirm before you remediate.

## Using it with an RMM

Save the script to the endpoint and run it as a file so `-SetExitCode` works:

```powershell
$u = 'https://raw.githubusercontent.com/YOUR-ORG/msp-security-audit/<COMMIT-SHA>/Invoke-MSPSecurityAudit.ps1'
$p = "$env:ProgramData\MSPSecAudit\Invoke-MSPSecurityAudit.ps1"
New-Item -ItemType Directory -Path (Split-Path $p) -Force | Out-Null
Invoke-WebRequest $u -OutFile $p -UseBasicParsing
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p -SetExitCode -AllowedRemoteTools 'YourRMM'
exit $LASTEXITCODE
```

The JSON report (`C:\ProgramData\MSPSecAudit\<COMPUTER>_<timestamp>.json`) can be collected by your RMM or PSA for trending.

## Security of this repo (please read)

`irm | iex` runs whatever the URL returns, with the rights of whoever runs it, often as admin on client machines. If this repository is ever compromised, everyone running the one-liner is compromised too. To protect yourself and the MSPs who use it:

1. **Pin to a commit or release tag, not `main`.** A URL like `.../msp-security-audit/<40-char-commit-sha>/Invoke-MSPSecurityAudit.ps1` can never change. Put pinned URLs in your RMM scripts.
2. **Lock down the GitHub account.** Turn on hardware-key or app-based 2FA, protect `main` (require PRs and reviews), require signed commits, and limit who has write access.
3. **Optionally, sign the script** with an Authenticode code-signing certificate and distribute the file-based method with `-ExecutionPolicy AllSigned`.
4. **Expect EDR alerts.** Some EDRs (CrowdStrike, SentinelOne, Defender for Endpoint, Huntress) flag `irm | iex` itself. Allow-list it by hash or path in your tooling instead of turning protections off.
5. **Review before you run.** Anyone can read the full source. It's one file with no dependencies.

## Requirements

- Windows 10 / 11, or Windows Server 2016+ (works on 2012 R2 with reduced coverage)
- Windows PowerShell 5.1 or PowerShell 7+
- Run as Administrator for full results (Security log, BitLocker, and Defender exclusions need it)
- Security-log checks need auditing turned on (logon events are on by default; 4698 task-creation needs "Audit Other Object Access Events")

---

# O365 User Investigation

`Invoke-O365UserInvestigation.ps1` is a one-command triage for a suspected compromised Microsoft 365 account (business email compromise, AiTM phishing, MFA fatigue). It's **read-only**: it collects evidence, flags what matters, and builds a timeline.

```powershell
irm https://raw.githubusercontent.com/YOUR-ORG/msp-security-audit/main/Invoke-O365UserInvestigation.ps1 | iex
```

It asks for the user, signs you in to Graph and Exchange Online, and opens the report when it's done. With options (for example, a customer tenant over GDAP):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/YOUR-ORG/msp-security-audit/main/Invoke-O365UserInvestigation.ps1))) `
  -UserPrincipalName jane@client.com -TenantId client.onmicrosoft.com -Days 14 -ExpectedCountries US,CA
```

### What it pulls and flags

| Area | Flags |
|---|---|
| **Sign-ins** (interactive + non-interactive) | Successes outside `-ExpectedCountries`, impossible travel, legacy auth, attack-tool user agents (axios, python-requests, BAV2ROPC…), MFA push spam (500121), password spraying, risky sign-ins, password-only sign-ins |
| **Inbox rules** (including hidden) | External forwarding, deletes, moves to RSS/Archive/Conversation History, mark-as-read, keywords like invoice/wire/payment, odd names like `.` or `..` |
| **Mailbox** | SMTP forwarding, FullAccess/SendAs delegates, new mobile devices, auditing disabled |
| **Entra** | New MFA methods, Temporary Access Pass, password resets, role changes, admin roles held, risky-user state |
| **App consents** | Third-party apps with mail/file scopes, and apps often abused in BEC (eM Client, PERFECTDATA, etc.) |
| **Unified Audit Log** | Rule and forwarding changes with source IP, consents, mass deletes, mailbox searches for finance terms, bulk downloads, mail accessed from IPs with no sign-in (token replay) |
| **Message trace** | Sent-mail spikes (internal phishing / spam), external recipients, top subjects |
| **Tenant** | Transport rules that redirect or BCC mail |

### Output

You get a case folder in `Documents\O365-Investigations\<user>_<timestamp>\` containing:

- `report.html`: findings, a **merged timeline**, sign-ins by IP, inbox rules, containment steps
- `containment_commands.ps1`: revoke sessions, disable rules, remove forwarding, and so on, with the user's flagged rule IDs filled in. **Nothing is executed. Review the file, then run it yourself.**
- CSVs for everything: sign-ins, sign-ins by IP, UAL, rules, directory audits, MFA methods, consents, message trace, timeline

### Requirements and permissions

- Modules: `Microsoft.Graph.Authentication`, `ExchangeOnlineManagement` (it offers to install them if missing)
- Roles: **Global Reader + Security Reader** cover most of it. The UAL needs **View-Only Audit Logs**, and reading MFA methods needs **Authentication Administrator**
- Graph sign-in logs need **Entra ID P1**. Without it, sign-ins are rebuilt from the UAL (no geolocation)
- Retention: Graph sign-ins and directory audits keep 30 days, the UAL 180 days (Audit Standard), and message trace 10 days

### Handling the output

The case folder contains personal data (IP addresses, locations, email metadata). Keep it in a restricted location, share it only with people working the case, and delete it when the case closes. That is in line with CCPA/CPRA and most MSP contracts.

## Contributing

PRs are welcome: new checks, false-positive fixes, and more RMM tool signatures. Each check should:

- Be **read-only**
- Call `Add-Finding` with a clear result and a practical recommendation
- Run under PowerShell 5.1 (no `??`, ternaries, or PS7-only cmdlets)

## Disclaimer

Provided as-is, without warranty. This script supports, but doesn't replace, EDR, a SIEM, or a professional incident response. If you find signs of an active compromise, isolate the machine and follow your incident response plan.

## License

MIT. See [LICENSE](LICENSE).
