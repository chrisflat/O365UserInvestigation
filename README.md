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
