<#
.SYNOPSIS
    O365 user investigation - pulls everything you need to triage a suspected compromised
    Microsoft 365 account into one HTML report, CSVs and a timeline. Read-only.

.DESCRIPTION
    For one user, collects and analyzes:
      - Account profile, admin roles, Entra ID Protection risk
      - Interactive + non-interactive sign-ins (Graph), with foreign-country, impossible-travel,
        legacy-auth, MFA-fatigue, password-spray and attack-tool user-agent detection
      - Directory audit events: MFA method registration, password resets, role changes, consents
      - Registered MFA methods (flags methods added during the window, Temporary Access Passes)
      - OAuth app consents (flags mail/file scopes and apps commonly abused in BEC)
      - Inbox rules (incl. hidden), mailbox forwarding, FullAccess/SendAs delegates, mobile devices
      - Tenant transport rules that redirect/BCC mail
      - Message trace of mail SENT by the user (volume spikes, external recipients, subjects)
      - Unified Audit Log: rule changes, forwarding, permission changes, consents, mass deletes,
        mailbox searches, MailItemsAccessed IPs, bulk file downloads
      - A merged, chronological timeline of the suspicious events
      - Containment commands (printed, NOT executed)

    Nothing in the tenant is changed.

.PARAMETER UserPrincipalName
    The suspect user, e.g. jane@contoso.com

.PARAMETER Days
    Look-back window. Default 30. (Graph sign-in/directory logs keep 30 days; UAL keeps 180+;
    message trace covers the last 10 days of this window.)

.PARAMETER ExpectedCountries
    Two-letter country codes where this user normally signs in. Default: US.
    Successful sign-ins from anywhere else are flagged High.

.PARAMETER TenantId
    Customer tenant ID or domain (for MSP/GDAP access). Omit for your home tenant.

.PARAMETER ExchangeOrganization
    Customer's *.onmicrosoft.com domain for Connect-ExchangeOnline -DelegatedOrganization.
    Defaults to -TenantId when that is a domain.

.PARAMETER SkipConnect
    Use existing Connect-MgGraph / Connect-ExchangeOnline sessions.

.PARAMETER UseDeviceCode
    Use device-code login for Graph (useful on servers / remote sessions).

.PARAMETER SkipAuditLog
    Skip the Unified Audit Log search (the slowest part).

.PARAMETER MaxSignIns
    Max sign-in records per type (interactive / non-interactive). Default 5000.

.PARAMETER MaxAuditRecords
    Max Unified Audit Log records. Default 20000 (hard limit 50000).

.PARAMETER OutputPath
    Base folder for the case folder. Default: Documents\O365-Investigations

.EXAMPLE
    irm https://raw.githubusercontent.com/<you>/<repo>/main/Invoke-O365UserInvestigation.ps1 | iex
    (prompts for the user)

.EXAMPLE
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/<you>/<repo>/main/Invoke-O365UserInvestigation.ps1))) -UserPrincipalName jane@contoso.com -Days 14 -ExpectedCountries US,CA

.NOTES
    Requires modules: Microsoft.Graph.Authentication, ExchangeOnlineManagement (offered to install if missing).
    Roles: Global Reader + Security Reader covers most data. The UAL needs "View-Only Audit Logs";
    reading MFA methods needs Authentication Administrator (or higher).
    Sign-in logs through Graph need Entra ID P1. Without it, sign-ins are rebuilt from the UAL (no geolocation).
    The output contains personal data (IPs, locations, email metadata). Store it securely.
#>
param(
    [string]$UserPrincipalName,
    [ValidateRange(1, 180)]
    [int]$Days = 30,
    [string[]]$ExpectedCountries = @('US'),
    [string]$TenantId,
    [string]$ExchangeOrganization,
    [switch]$SkipConnect,
    [switch]$UseDeviceCode,
    [switch]$SkipAuditLog,
    [int]$MaxSignIns = 5000,
    [ValidateRange(100, 50000)]
    [int]$MaxAuditRecords = 20000,
    [string]$OutputPath = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'O365-Investigations')
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$O365InvVersion = '1.0.0'

#region ------------------------------------------------------------------ Helpers

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Timeline = New-Object System.Collections.Generic.List[object]
$script:Notes = New-Object System.Collections.Generic.List[string]
$script:Rank = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3; 'Pass' = 4 }

function Add-Finding {
    param([string]$Area, [string]$Check, [ValidateSet('High', 'Medium', 'Low', 'Info', 'Pass')][string]$Severity, [string]$Result, [string]$Detail = '', [string]$Recommendation = '')
    $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Check = $Check; Result = $Result; Detail = $Detail; Recommendation = $Recommendation })
}

function Add-TimelineEvent {
    param($Time, [string]$Source, [string]$Event, [string]$Detail = '', [string]$IP = '', [string]$Severity = 'Info')
    if (-not $Time) { return }
    $script:Timeline.Add([pscustomobject]@{ Time = $Time; Severity = $Severity; Source = $Source; Event = $Event; IP = $IP; Detail = $Detail })
}

function Write-Step([string]$m) { Write-Host "  [*] $m" -ForegroundColor DarkCyan }
function Write-Warn([string]$m) { Write-Host "  [!] $m" -ForegroundColor Yellow; $script:Notes.Add($m) }

function ConvertTo-LocalTime {
    param($Value, [switch]$AssumeUtc)
    if (-not $Value) { return $null }
    try {
        if ($Value -is [datetime]) { $dt = $Value }
        else { $dt = [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
        if ($AssumeUtc -and $dt.Kind -eq 'Unspecified') { $dt = [datetime]::SpecifyKind($dt, 'Utc') }
        return $dt.ToLocalTime()
    }
    catch { return $null }
}

function Limit-List {
    param([object[]]$Items, [int]$Max = 20)
    $a = @($Items | Where-Object { $_ })
    if ($a.Count -le $Max) { return ($a -join '; ') }
    return ((($a | Select-Object -First $Max) -join '; ') + "; ...and $($a.Count - $Max) more")
}

function Invoke-GraphGet {
    param([string]$Uri, [int]$Max = 100000)
    $out = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next -and $out.Count -lt $Max) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject -ErrorAction Stop
        if ($r.PSObject.Properties.Name -contains 'value') {
            foreach ($v in @($r.value)) { $out.Add($v) }
            $next = $r.'@odata.nextLink'
        }
        else { $out.Add($r); $next = $null }
    }
    return $out.ToArray()
}

function Get-CleanIP([string]$ip) {
    if (-not $ip) { return '' }
    if ($ip -match '^\[([0-9a-fA-F:\.]+)\](:\d+)?$') { return $Matches[1] }
    if ($ip -match '^(\d{1,3}(\.\d{1,3}){3}):\d+$') { return $Matches[1] }
    return $ip
}

function Test-PublicIP([string]$IP) {
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($IP, [ref]$a)) { return $false }
    if ([System.Net.IPAddress]::IsLoopback($a)) { return $false }
    if ($a.AddressFamily -eq 'InterNetworkV6') { return -not ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or (($a.GetAddressBytes()[0] -band 0xFE) -eq 0xFC)) }
    $b = $a.GetAddressBytes()
    if ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or $b[0] -eq 0 -or $b[0] -ge 224) { return $false }
    return $true
}

function Get-DistanceKm([double]$lat1, [double]$lon1, [double]$lat2, [double]$lon2) {
    $r = 6371.0; $rad = [Math]::PI / 180
    $dLat = ($lat2 - $lat1) * $rad; $dLon = ($lon2 - $lon1) * $rad
    $a = [Math]::Pow([Math]::Sin($dLat / 2), 2) + [Math]::Cos($lat1 * $rad) * [Math]::Cos($lat2 * $rad) * [Math]::Pow([Math]::Sin($dLon / 2), 2)
    return 2 * $r * [Math]::Atan2([Math]::Sqrt($a), [Math]::Sqrt(1 - $a))
}

function Get-SmtpAddresses([object[]]$Values) {
    $out = @()
    foreach ($v in @($Values)) { foreach ($m in [regex]::Matches([string]$v, '[\w\.\-+'']+@[\w\-]+(\.[\w\-]+)+')) { $out += $m.Value.ToLower() } }
    return $out | Select-Object -Unique
}

function Protect-Phone([string]$p) {
    if (-not $p) { return '' }
    $d = $p -replace '\D', ''
    if ($d.Length -le 4) { return '****' }
    return ('*' * ($d.Length - 4)) + $d.Substring($d.Length - 4)
}

$SuspiciousUA = '(?i)axios|python-requests|python-urllib|aiohttp|node-fetch|go-http-client|curl/|wget|okhttp|libwww|java/|postmanruntime|bav2ropc|powershell|httpclient|headless'
$LegacyClients = 'Exchange ActiveSync', 'IMAP4', 'POP3', 'Authenticated SMTP', 'Other clients', 'Exchange Web Services', 'Outlook Anywhere (RPC over HTTP)', 'MAPI Over HTTP', 'Offline Address Book', 'AutoDiscover', 'Exchange Online PowerShell'
$BecKeywords = '(?i)invoice|payment|wire|bank|\bach\b|remit|transfer|paypal|w-?2|payroll|direct deposit|routing|hack|phish|compromis|suspicious|spam|fraud|password|\bmfa\b|security|helpdesk|it support'
$HideFolders = '(?i)rss|conversation history|archive|deleted items|junk|notes|sync issues|clutter|outbox|scheduled'
$RiskyScopes = '(?i)\bMail\.(Read|ReadWrite|Send|ReadBasic)|MailboxSettings\.ReadWrite|EWS\.AccessAsUser\.All|IMAP\.AccessAsUser\.All|POP\.AccessAsUser\.All|SMTP\.Send|Files\.(Read|ReadWrite)\.All|Sites\.(Read|ReadWrite)\.All|Contacts\.Read|full_access_as_user|Directory\.ReadWrite|User\.ReadWrite\.All'
$KnownAbusedApps = '(?i)em ?client|perfectdata|newsletter software|supermailer|sigparser|rclone|spike|zoominfo|mail ?bird|bluemail'
$MicrosoftTenants = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47'

#endregion

#region ------------------------------------------------------------------ Setup & connect

Write-Host ''
Write-Host "O365 User Investigation v$O365InvVersion" -ForegroundColor Cyan

if (-not $UserPrincipalName) { $UserPrincipalName = Read-Host 'Suspect user (UPN / email)' }
$UserPrincipalName = $UserPrincipalName.Trim().ToLower()
if ($UserPrincipalName -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw "Invalid UPN: $UserPrincipalName" }

$start = (Get-Date).AddDays(-$Days)
$end = Get-Date
$sinceIso = $start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

foreach ($mod in 'Microsoft.Graph.Authentication', 'ExchangeOnlineManagement') {
    if (-not (Get-Module -ListAvailable -Name $mod)) {
        $ans = Read-Host "Module $mod is not installed. Install it for the current user now? (Y/N)"
        if ($ans -match '^[Yy]') {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Install-Module $mod -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
        }
        else { throw "$mod is required." }
    }
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
Import-Module ExchangeOnlineManagement -ErrorAction Stop

if (-not $SkipConnect) {
    Write-Step 'Connecting to Microsoft Graph'
    $scopes = 'User.Read.All', 'AuditLog.Read.All', 'Directory.Read.All', 'UserAuthenticationMethod.Read.All', 'IdentityRiskyUser.Read.All', 'Application.Read.All'
    $gp = @{ Scopes = $scopes; NoWelcome = $true; ErrorAction = 'Stop' }
    if ($TenantId) { $gp.TenantId = $TenantId }
    if ($UseDeviceCode) { $gp.UseDeviceCode = $true }
    Connect-MgGraph @gp

    Write-Step 'Connecting to Exchange Online'
    $ep = @{ ShowBanner = $false; ErrorAction = 'Stop' }
    if (-not $ExchangeOrganization -and $TenantId -and $TenantId -match '\.') { $ExchangeOrganization = $TenantId }
    if ($ExchangeOrganization) { $ep.DelegatedOrganization = $ExchangeOrganization }
    if ($UseDeviceCode) { $ep.Device = $true }
    Connect-ExchangeOnline @ep
}

$ctx = Get-MgContext
$tenantLabel = if ($ctx) { $ctx.TenantId } else { 'unknown' }
$caseName = '{0}_{1}' -f ($UserPrincipalName -replace '[^\w\.\-@]', '_'), (Get-Date -Format 'yyyyMMdd-HHmmss')
$caseDir = Join-Path $OutputPath $caseName
New-Item -ItemType Directory -Path $caseDir -Force | Out-Null

#endregion

#region ------------------------------------------------------------------ Entra: user, roles, risk

Write-Step 'Account profile'
$user = $null
try {
    $sel = 'id,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,lastPasswordChangeDateTime,signInSessionsValidFromDateTime,onPremisesSyncEnabled,jobTitle,department,proxyAddresses,assignedLicenses'
    $user = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$([uri]::EscapeDataString($UserPrincipalName))?`$select=$sel" -OutputType PSObject -ErrorAction Stop
}
catch { throw "Could not find user $UserPrincipalName in tenant $tenantLabel : $($_.Exception.Message)" }
$uid = $user.id

$pwChanged = ConvertTo-LocalTime $user.lastPasswordChangeDateTime
$sessValid = ConvertTo-LocalTime $user.signInSessionsValidFromDateTime
Add-Finding 'Account' 'Profile' 'Info' "$($user.displayName) <$($user.userPrincipalName)>" ("Enabled: $($user.accountEnabled); Created: $(ConvertTo-LocalTime $user.createdDateTime); Password last changed: $pwChanged; Sessions valid from: $sessValid; Synced from AD: $([bool]$user.onPremisesSyncEnabled); Title: $($user.jobTitle)")
if ($pwChanged) { Add-TimelineEvent $pwChanged 'Entra' 'Password last changed' '' '' 'Info' }
if ($sessValid -and $sessValid -gt $start) { Add-TimelineEvent $sessValid 'Entra' 'Sessions revoked (signInSessionsValidFrom)' '' '' 'Info' }

try {
    $roles = @(Invoke-GraphGet "https://graph.microsoft.com/v1.0/users/$uid/transitiveMemberOf/microsoft.graph.directoryRole")
    if ($roles) { Add-Finding 'Account' 'Admin roles' 'High' "User holds $($roles.Count) admin role(s)" (Limit-List $roles.displayName) 'A compromised admin means the whole tenant may be compromised. Widen the investigation to tenant-level changes.' }
    else { Add-Finding 'Account' 'Admin roles' 'Pass' 'No directory roles' }
}
catch { Write-Warn "Roles: $($_.Exception.Message)" }

try {
    $risk = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers/$uid" -OutputType PSObject -ErrorAction Stop
    if ($risk.riskLevel -in 'high', 'medium') { Add-Finding 'Account' 'Entra ID Protection' 'High' "User risk: $($risk.riskLevel) ($($risk.riskState))" "Detail: $($risk.riskDetail); Updated: $(ConvertTo-LocalTime $risk.riskLastUpdatedDateTime)" 'Review the risk detections in the Entra portal.' }
    else { Add-Finding 'Account' 'Entra ID Protection' 'Info' "User risk: $($risk.riskLevel) ($($risk.riskState))" }
}
catch { $script:Notes.Add('Entra ID Protection risk not available (needs Entra ID P2).') }

#endregion

#region ------------------------------------------------------------------ Entra: sign-ins

Write-Step 'Sign-in logs (interactive + non-interactive)'
$signIns = New-Object System.Collections.Generic.List[object]
$signInSource = 'Graph'
try {
    foreach ($t in 'interactiveUser', 'nonInteractiveUser') {
        $f = "userId eq '$uid' and createdDateTime ge $sinceIso and signInEventTypes/any(x: x eq '$t')"
        $raw = @(Invoke-GraphGet "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=$([uri]::EscapeDataString($f))&`$top=500" -Max $MaxSignIns)
        if ($raw.Count -ge $MaxSignIns) { Write-Warn "$t sign-ins capped at $MaxSignIns (raise -MaxSignIns for more)." }
        foreach ($s in $raw) {
            $signIns.Add([pscustomobject]@{
                    Time       = ConvertTo-LocalTime $s.createdDateTime
                    Type       = if ($t -eq 'interactiveUser') { 'Interactive' } else { 'NonInteractive' }
                    Success    = ([int]$s.status.errorCode -eq 0)
                    ErrorCode  = [int]$s.status.errorCode
                    Failure    = $s.status.failureReason
                    IP         = $s.ipAddress
                    City       = $s.location.city
                    State      = $s.location.state
                    Country    = $s.location.countryOrRegion
                    Lat        = $s.location.geoCoordinates.latitude
                    Lon        = $s.location.geoCoordinates.longitude
                    ASN        = $s.autonomousSystemNumber
                    App        = $s.appDisplayName
                    ClientApp  = $s.clientAppUsed
                    UserAgent  = $s.userAgent
                    OS         = $s.deviceDetail.operatingSystem
                    Browser    = $s.deviceDetail.browser
                    Managed    = $s.deviceDetail.isManaged
                    Compliant  = $s.deviceDetail.isCompliant
                    AuthReq    = $s.authenticationRequirement
                    CAStatus   = $s.conditionalAccessStatus
                    Risk       = $s.riskLevelDuringSignIn
                    RiskEvents = (@($s.riskEventTypes_v2) -join ',')
                    CorrId     = $s.correlationId
                })
        }
    }
}
catch {
    $signInSource = 'UAL'
    Write-Warn "Graph sign-in logs unavailable ($($_.Exception.Message.Split([Environment]::NewLine)[0])). Sign-ins will be rebuilt from the Unified Audit Log, without geolocation."
}

#endregion

#region ------------------------------------------------------------------ Entra: directory audits, MFA methods, consents

Write-Step 'Directory audit events'
$dirAudits = @()
try {
    $a1 = @(Invoke-GraphGet ("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=" + [uri]::EscapeDataString("activityDateTime ge $sinceIso and targetResources/any(t:t/id eq '$uid')")))
    $a2 = @(Invoke-GraphGet ("https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=" + [uri]::EscapeDataString("activityDateTime ge $sinceIso and initiatedBy/user/id eq '$uid'")))
    $seen = @{}
    $dirAudits = foreach ($a in ($a1 + $a2)) {
        if ($seen.ContainsKey($a.id)) { continue }; $seen[$a.id] = 1
        $by = if ($a.initiatedBy.user.userPrincipalName) { $a.initiatedBy.user.userPrincipalName } else { $a.initiatedBy.app.displayName }
        [pscustomobject]@{
            Time     = ConvertTo-LocalTime $a.activityDateTime
            Activity = $a.activityDisplayName
            Result   = $a.result
            By       = $by
            ByIP     = $a.initiatedBy.user.ipAddress
            Targets  = (@($a.targetResources | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join ', ')
            Category = $a.category
        }
    }
    $dirAudits = @($dirAudits | Sort-Object Time)
    $hi = '(?i)security info|authentication method|consent to application|add delegated permission|add app role assignment|service principal credentials|application credentials|add owner|add member to role|reset password|reset user password|change user password|disable strong authentication|update stspolicy'
    $flag = @($dirAudits | Where-Object { $_.Activity -match $hi })
    foreach ($e in $flag) {
        $sev = if ($e.Activity -match '(?i)consent|credentials|add owner|member to role|security info|authentication method') { 'High' } else { 'Medium' }
        Add-TimelineEvent $e.Time 'Entra audit' $e.Activity "By $($e.By) -> $($e.Targets) ($($e.Result))" $e.ByIP $sev
    }
    if ($flag) { Add-Finding 'Entra' 'Sensitive directory changes' 'High' "$($flag.Count) sensitive change(s) (MFA, password, consent, roles)" (Limit-List ($flag | ForEach-Object { "$($_.Time.ToString('yyyy-MM-dd HH:mm')) $($_.Activity) by $($_.By)" })) 'Confirm with the user and helpdesk. Attackers register their own MFA method to keep access.' }
    else { Add-Finding 'Entra' 'Sensitive directory changes' 'Pass' 'None in window' }
}
catch { Write-Warn "Directory audits: $($_.Exception.Message.Split([Environment]::NewLine)[0])" }

Write-Step 'Registered MFA methods'
$methods = @()
try {
    $raw = @(Invoke-GraphGet "https://graph.microsoft.com/beta/users/$uid/authentication/methods")
    $methods = foreach ($m in $raw) {
        $type = ([string]$m.'@odata.type') -replace '#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
        $detail = switch -Regex ($type) {
            '^phone$' { "$($m.phoneType) $(Protect-Phone $m.phoneNumber)" }
            '^email$' { $m.emailAddress }
            'microsoftAuthenticator' { "$($m.displayName) $($m.deviceTag) v$($m.phoneAppVersion)" }
            'fido2' { $m.model }
            'windowsHelloForBusiness' { $m.displayName }
            'temporaryAccessPass' { "TAP lifetime $($m.lifetimeInMinutes) min, usable once: $($m.isUsableOnce)" }
            default { $m.displayName }
        }
        [pscustomobject]@{ Type = $type; Detail = $detail; Created = (ConvertTo-LocalTime $m.createdDateTime) }
    }
    $methods = @($methods | Where-Object { $_.Type -ne 'password' })
    $newM = @($methods | Where-Object { $_.Created -and $_.Created -gt $start })
    foreach ($m in $newM) { Add-TimelineEvent $m.Created 'MFA methods' "MFA method registered: $($m.Type)" $m.Detail '' 'High' }
    if ($newM) { Add-Finding 'Entra' 'New MFA methods' 'High' "$($newM.Count) method(s) registered in window" (Limit-List ($newM | ForEach-Object { "$($_.Type): $($_.Detail) ($($_.Created))" })) 'Check with the user. Remove any method they do not recognize.' }
    if ($methods | Where-Object Type -match 'temporaryAccessPass') { Add-Finding 'Entra' 'Temporary Access Pass' 'Medium' 'User has a Temporary Access Pass' '' 'Confirm the helpdesk issued it.' }
    Add-Finding 'Entra' 'MFA methods (inventory)' 'Info' "$($methods.Count) method(s)" (Limit-List ($methods | ForEach-Object { "$($_.Type): $($_.Detail)" }))
    if ($methods.Count -eq 0) { Add-Finding 'Entra' 'MFA methods' 'High' 'No MFA methods registered' '' 'Make sure MFA is enforced for this user.' }
}
catch { Write-Warn "MFA methods: $($_.Exception.Message.Split([Environment]::NewLine)[0]) (needs UserAuthenticationMethod.Read.All and Authentication Administrator)" }

Write-Step 'OAuth app consents'
$grants = @()
try {
    $raw = @(Invoke-GraphGet "https://graph.microsoft.com/v1.0/users/$uid/oauth2PermissionGrants")
    $spCache = @{}
    $grants = foreach ($g in $raw) {
        if (-not $spCache.ContainsKey($g.clientId)) {
            try { $spCache[$g.clientId] = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($g.clientId)?`$select=displayName,appId,publisherName,verifiedPublisher,appOwnerOrganizationId,createdDateTime" -OutputType PSObject -ErrorAction Stop }
            catch { $spCache[$g.clientId] = $null }
        }
        $sp = $spCache[$g.clientId]
        [pscustomobject]@{
            App       = if ($sp) { $sp.displayName } else { $g.clientId }
            AppId     = if ($sp) { $sp.appId } else { '' }
            Publisher = if ($sp -and $sp.verifiedPublisher.displayName) { "$($sp.verifiedPublisher.displayName) (verified)" } elseif ($sp) { "$($sp.publisherName) (unverified)" } else { '' }
            Microsoft = [bool]($sp -and ($MicrosoftTenants -contains [string]$sp.appOwnerOrganizationId))
            Scopes    = $g.scope
            SPCreated = if ($sp) { ConvertTo-LocalTime $sp.createdDateTime } else { $null }
        }
    }
    $bad = @($grants | Where-Object { -not $_.Microsoft -and ($_.Scopes -match $RiskyScopes -or $_.App -match $KnownAbusedApps) })
    foreach ($b in $bad) {
        $sev = if ($b.App -match $KnownAbusedApps) { 'High' } else { 'Medium' }
        Add-Finding 'Entra' "App consent: $($b.App)" $sev "Third-party app with mailbox/file access" "Publisher: $($b.Publisher); Scopes: $($b.Scopes); App ID: $($b.AppId)" 'If the user did not knowingly authorize this app, remove the grant. Apps like this are used to keep access to a mailbox after a password reset.'
        if ($b.SPCreated -and $b.SPCreated -gt $start) { Add-TimelineEvent $b.SPCreated 'Entra' "App first added to tenant: $($b.App)" $b.Scopes '' $sev }
    }
    if (-not $bad) { Add-Finding 'Entra' 'App consents' 'Pass' "$(@($grants).Count) grant(s), none risky" }
}
catch { Write-Warn "OAuth grants: $($_.Exception.Message.Split([Environment]::NewLine)[0])" }

#endregion

#region ------------------------------------------------------------------ Exchange: mailbox, rules, perms, devices

Write-Step 'Mailbox configuration, inbox rules, delegates, devices'
$internalDomains = @()
try { $internalDomains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object { $_.DomainName.ToString().ToLower() }) } catch {}
function Test-ExternalAddress([string]$a) { if (-not $a -or $a -notmatch '@') { return $false }; return ($internalDomains -notcontains ($a.Split('@')[-1])) }

$rulesOut = @()
try {
    $mbx = Get-EXOMailbox -Identity $UserPrincipalName -Properties ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward, GrantSendOnBehalfTo, AuditEnabled, HiddenFromAddressListsEnabled -ErrorAction Stop

    if ($mbx.ForwardingSmtpAddress) {
        $ext = Test-ExternalAddress (([string]$mbx.ForwardingSmtpAddress) -replace '^smtp:', '')
        $sev = 'Medium'; if ($ext) { $sev = 'High' }
        Add-Finding 'Mailbox' 'Mailbox forwarding (SMTP)' $sev "Mail is forwarded to $($mbx.ForwardingSmtpAddress)" "Keep a copy in the mailbox: $($mbx.DeliverToMailboxAndForward)" 'Remove the forwarding unless it is documented and approved.'
    }
    if ($mbx.ForwardingAddress) { Add-Finding 'Mailbox' 'Mailbox forwarding (recipient)' 'Medium' "Mail is forwarded to recipient $($mbx.ForwardingAddress)" '' 'Check that this forwarding is approved.' }
    if (-not $mbx.ForwardingSmtpAddress -and -not $mbx.ForwardingAddress) { Add-Finding 'Mailbox' 'Mailbox forwarding' 'Pass' 'No mailbox-level forwarding' }
    if (-not $mbx.AuditEnabled) { Add-Finding 'Mailbox' 'Mailbox auditing' 'Medium' 'Mailbox auditing disabled' '' 'Turn on mailbox auditing. Without it, mailbox activity will be missing from the UAL.' }
    if ($mbx.GrantSendOnBehalfTo) { Add-Finding 'Mailbox' 'Send on behalf' 'Info' 'Send-on-behalf delegates' (Limit-List @($mbx.GrantSendOnBehalfTo)) }

    # Inbox rules
    $rules = @(Get-InboxRule -Mailbox $UserPrincipalName -IncludeHidden -ErrorAction Stop | Where-Object { $_.Name -ne 'Junk E-mail Rule' })
    foreach ($r in $rules) {
        $reasons = @(); $score = 0
        $fwd = @(Get-SmtpAddresses (@($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo)))
        $fwdAny = @($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo) | Where-Object { $_ }
        $extFwd = @($fwd | Where-Object { Test-ExternalAddress $_ })
        if ($extFwd) { $reasons += "forwards externally to $($extFwd -join ', ')"; $score += 3 }
        elseif ($fwdAny) { $reasons += 'forwards/redirects internally'; $score += 1 }
        if ($r.DeleteMessage) { $reasons += 'deletes messages'; $score += 2 }
        if ($r.MoveToFolder -and ([string]$r.MoveToFolder) -match $HideFolders) { $reasons += "moves to '$($r.MoveToFolder)'"; $score += 2 }
        if ($r.MarkAsRead) { $reasons += 'marks as read'; $score += 1 }
        $cond = (@($r.SubjectContainsWords) + @($r.BodyContainsWords) + @($r.SubjectOrBodyContainsWords) + @($r.FromAddressContainsWords) + @($r.From)) -join ' '
        if ($cond -match $BecKeywords) { $reasons += "keyword condition ($($Matches[0]))"; $score += 2 }
        if ($r.Name -match '^[\W_]{1,5}$' -or $r.Name.Length -le 2) { $reasons += "odd rule name '$($r.Name)'"; $score += 2 }
        $sev = if ($score -ge 3) { 'High' } elseif ($score -ge 1) { 'Medium' } else { 'Info' }
        $rulesOut += [pscustomobject]@{
            Severity    = $sev; Name = $r.Name; Enabled = $r.Enabled; Priority = $r.Priority
            Flags       = ($reasons -join '; ')
            Description = ([string]$r.Description -replace '\s+', ' ').Trim()
            RuleId      = $r.Identity
        }
    }
    $sus = @($rulesOut | Where-Object { $_.Severity -in 'High', 'Medium' })
    foreach ($s in $sus) { Add-Finding 'Mailbox' "Inbox rule: $($s.Name)" $s.Severity $s.Flags $s.Description 'Classic sign of a compromised mailbox. Export it as evidence, then disable it.' }
    if (-not $sus) { Add-Finding 'Mailbox' 'Inbox rules' 'Pass' "$($rulesOut.Count) rule(s), none suspicious" }

    # Delegates
    $fa = @(Get-EXOMailboxPermission -Identity $UserPrincipalName -ErrorAction SilentlyContinue | Where-Object { -not $_.IsInherited -and $_.User -notmatch 'NT AUTHORITY\\SELF|^S-1-5' -and ($_.AccessRights -join ',') -match 'FullAccess' })
    if ($fa) { Add-Finding 'Mailbox' 'FullAccess delegates' 'Medium' "$($fa.Count) account(s) have FullAccess" (Limit-List $fa.User) 'Confirm each delegate is expected.' }
    $sa = @(Get-EXORecipientPermission -Identity $UserPrincipalName -ErrorAction SilentlyContinue | Where-Object { $_.Trustee -notmatch 'NT AUTHORITY\\SELF' })
    if ($sa) { Add-Finding 'Mailbox' 'SendAs delegates' 'Medium' "$($sa.Count) account(s) can SendAs" (Limit-List $sa.Trustee) 'Confirm each delegate is expected.' }

    # Mobile devices
    $devs = @(Get-MobileDevice -Mailbox $UserPrincipalName -ErrorAction SilentlyContinue)
    $newDevs = @()
    foreach ($d in $devs) {
        $fs = ConvertTo-LocalTime $d.FirstSyncTime -AssumeUtc
        if ($fs -and $fs -gt $start) { $newDevs += "$($d.DeviceModel) / $($d.DeviceOS) / $($d.ClientType) / $($d.DeviceUserAgent) (first sync $fs)"; Add-TimelineEvent $fs 'Exchange' "New mobile device: $($d.DeviceModel) $($d.DeviceOS)" $d.DeviceUserAgent '' 'Medium' }
    }
    if ($newDevs) { Add-Finding 'Mailbox' 'New mobile devices' 'Medium' "$($newDevs.Count) device(s) first synced in window" (Limit-List $newDevs) 'Check with the user. Attackers add ActiveSync/Outlook devices to keep syncing the mailbox.' }
    if ($devs) { Add-Finding 'Mailbox' 'Mobile devices (inventory)' 'Info' "$($devs.Count) device(s)" (Limit-List ($devs | ForEach-Object { "$($_.DeviceModel) $($_.DeviceOS) [$($_.ClientType)]" })) }
}
catch { Write-Warn "Mailbox checks: $($_.Exception.Message.Split([Environment]::NewLine)[0])" }

# Tenant transport rules that silently copy/redirect mail
try {
    $tr = @(Get-TransportRule -ErrorAction Stop | Where-Object { $_.RedirectMessageTo -or $_.BlindCopyTo -or $_.AddToRecipients -or $_.CopyTo })
    if ($tr) { Add-Finding 'Tenant' 'Transport rules copying mail' 'Medium' "$($tr.Count) transport rule(s) redirect/copy mail" (Limit-List ($tr | ForEach-Object { "$($_.Name) (changed $($_.WhenChanged)) -> $(@($_.RedirectMessageTo) + @($_.BlindCopyTo) + @($_.AddToRecipients) + @($_.CopyTo) -join ',')" })) 'Confirm these are approved, especially any changed recently.' }
}
catch {}

#endregion

#region ------------------------------------------------------------------ Exchange: message trace (sent mail)

Write-Step 'Message trace (mail sent by user, last 10 days max)'
$trace = @()
try {
    $mtStart = (Get-Date).AddDays( - [Math]::Min($Days, 10))
    if (Get-Command Get-MessageTraceV2 -ErrorAction SilentlyContinue) {
        $raw = @(Get-MessageTraceV2 -SenderAddress $UserPrincipalName -StartDate $mtStart -EndDate $end -ResultSize 5000 -ErrorAction Stop)
    }
    else {
        $raw = @(); $page = 1
        do { $b = @(Get-MessageTrace -SenderAddress $UserPrincipalName -StartDate $mtStart -EndDate $end -PageSize 5000 -Page $page -ErrorAction Stop); $raw += $b; $page++ } while ($b.Count -eq 5000 -and $page -le 10)
    }
    $trace = @($raw | ForEach-Object {
            [pscustomobject]@{ Time = (ConvertTo-LocalTime $_.Received -AssumeUtc); Recipient = ([string]$_.RecipientAddress).ToLower(); Subject = $_.Subject; Status = $_.Status; FromIP = $_.FromIP }
        })
    if ($trace) {
        $ext = @($trace | Where-Object { Test-ExternalAddress $_.Recipient })
        $peak = $trace | Group-Object { $_.Time.ToString('yyyy-MM-dd HH:00') } | Sort-Object Count -Descending | Select-Object -First 1
        $subj = $trace | Group-Object Subject | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "'$($_.Name)' x$($_.Count)" }
        $sev = 'Info'
        if ($peak.Count -ge 100) { $sev = 'High' } elseif ($peak.Count -ge 40) { $sev = 'Medium' }
        Add-Finding 'Mail flow' 'Sent mail volume' $sev "$($trace.Count) message(s) sent, $(@($ext.Recipient | Select-Object -Unique).Count) unique external recipient(s); peak $($peak.Count) in hour $($peak.Name)" "Top subjects: $(Limit-List $subj 10)" $(if ($sev -ne 'Info') { 'A spike in sent mail usually means the mailbox is being used for phishing or spam. Check the subjects and recipients.' })
        if ($sev -ne 'Info') { Add-TimelineEvent ([datetime]::ParseExact($peak.Name, 'yyyy-MM-dd HH:00', $null)) 'Message trace' "Send spike: $($peak.Count) messages in one hour" '' '' $sev }
    }
    else { Add-Finding 'Mail flow' 'Sent mail' 'Info' 'No sent mail in message trace window' }
}
catch { Write-Warn "Message trace: $($_.Exception.Message.Split([Environment]::NewLine)[0])" }

#endregion

#region ------------------------------------------------------------------ Unified Audit Log

$ual = @()
if (-not $SkipAuditLog) {
    Write-Step "Unified Audit Log ($Days days, up to $MaxAuditRecords records - this can take a few minutes)"
    try {
        $sid = [guid]::NewGuid().ToString()
        $rawUal = New-Object System.Collections.Generic.List[object]
        $total = $null
        do {
            $batch = @(Search-UnifiedAuditLog -StartDate $start -EndDate $end -UserIds $UserPrincipalName -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000 -ErrorAction Stop)
            foreach ($b in $batch) { $rawUal.Add($b) }
            if ($batch.Count -gt 0 -and -not $total) { $total = $batch[0].ResultCount }
            Write-Host "      ...$($rawUal.Count) / $total" -ForegroundColor DarkGray
        } while ($batch.Count -gt 0 -and $rawUal.Count -lt $MaxAuditRecords -and $rawUal.Count -lt $total)
        if ($total -gt $rawUal.Count) { Write-Warn "UAL returned $($rawUal.Count) of $total records. Narrow -Days or raise -MaxAuditRecords." }

        $ual = foreach ($r in $rawUal) {
            $d = $null; try { $d = $r.AuditData | ConvertFrom-Json } catch {}
            if (-not $d) { continue }
            $ip = Get-CleanIP ([string]$(if ($d.ClientIP) { $d.ClientIP } elseif ($d.ClientIPAddress) { $d.ClientIPAddress } else { $d.ActorIpAddress }))
            $ua = $d.UserAgent
            if (-not $ua -and $d.ExtendedProperties) { $ua = ($d.ExtendedProperties | Where-Object Name -eq 'UserAgent').Value }
            $detail = ''
            if ($d.Parameters) { $detail = (@($d.Parameters) | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' | ' }
            elseif ($d.OperationProperties) { $detail = (@($d.OperationProperties) | Where-Object { $_.Name -match 'RuleName|RuleActions|RuleCondition|QueryText' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' | ' }
            if ($d.QueryText) { $detail = "Query: $($d.QueryText)" }
            if (-not $detail -and $d.ObjectId) { $detail = [string]$d.ObjectId }
            if ($d.Operation -match 'UserLogin') { $detail = "Error $($d.ErrorNumber) $($d.LogonError)" }
            [pscustomobject]@{
                Time      = ConvertTo-LocalTime $d.CreationTime -AssumeUtc
                Operation = $d.Operation
                Workload  = $d.Workload
                IP        = $ip
                UserAgent = $ua
                AppId     = $(if ($d.AppId) { $d.AppId } else { $d.ClientAppId })
                Count     = $(if ($d.OperationCount) { [int]$d.OperationCount } else { 1 })
                Detail    = if ($detail.Length -gt 1000) { $detail.Substring(0, 1000) } else { $detail }
                ErrorNum  = $d.ErrorNumber
            }
        }
        $ual = @($ual | Sort-Object Time)

        # Rule / forwarding / permission / consent operations
        $keyOps = @{
            'New-InboxRule' = 'High'; 'Set-InboxRule' = 'High'; 'UpdateInboxRules' = 'High'; 'Enable-InboxRule' = 'Medium'
            'Remove-InboxRule' = 'Medium'; 'Set-Mailbox' = 'Medium'; 'Add-MailboxPermission' = 'High'; 'Add-RecipientPermission' = 'High'
            'Add-MailboxFolderPermission' = 'Medium'; 'Set-MailboxFolderPermission' = 'Medium'; 'Consent to application.' = 'High'
            'Add delegated permission grant.' = 'High'; 'Add app role assignment grant to user.' = 'Medium'; 'New-TransportRule' = 'High'
            'Set-TransportRule' = 'High'; 'Set-OwaMailboxPolicy' = 'Medium'; 'Set-CASMailbox' = 'Medium'; 'New-ManagementRoleAssignment' = 'High'
            'Add member to role.' = 'High'; 'Update user.' = 'Low'; 'Register security info' = 'High'
        }
        $keyHits = @($ual | Where-Object { $keyOps.ContainsKey($_.Operation) })
        foreach ($k in $keyHits) {
            $sev = $keyOps[$k.Operation]
            if ($k.Operation -eq 'Set-Mailbox' -and $k.Detail -match '(?i)Forwarding') { $sev = 'High' }
            if ($k.Operation -eq 'Set-Mailbox' -and $k.Detail -notmatch '(?i)Forwarding|DeliverTo|GrantSendOnBehalf') { continue }
            Add-TimelineEvent $k.Time 'UAL' $k.Operation $k.Detail $k.IP $sev
        }
        $ruleOps = @($keyHits | Where-Object { $_.Operation -match 'InboxRule' })
        if ($ruleOps) { Add-Finding 'Audit log' 'Inbox rule changes' 'High' "$($ruleOps.Count) inbox rule change(s) in window" (Limit-List ($ruleOps | ForEach-Object { "$($_.Time.ToString('MM-dd HH:mm')) $($_.Operation) from $($_.IP): $($_.Detail)" }) 10) 'Compare the source IPs with known-good sign-ins. A rule created from an attacker IP confirms the compromise.' }
        $fwdOps = @($keyHits | Where-Object { $_.Operation -eq 'Set-Mailbox' -and $_.Detail -match '(?i)Forwarding' })
        if ($fwdOps) { Add-Finding 'Audit log' 'Forwarding changes' 'High' "$($fwdOps.Count) forwarding change(s)" (Limit-List ($fwdOps | ForEach-Object { "$($_.Time) from $($_.IP): $($_.Detail)" })) }
        $consentOps = @($keyHits | Where-Object { $_.Operation -match '(?i)consent|permission grant' })
        if ($consentOps) { Add-Finding 'Audit log' 'App consents' 'High' "$($consentOps.Count) consent event(s)" (Limit-List ($consentOps | ForEach-Object { "$($_.Time): $($_.Detail)" })) 'Look up each consented app. Remove any the user does not recognize.' }

        # Mass deletion
        $del = @($ual | Where-Object { $_.Operation -in 'SoftDelete', 'HardDelete', 'MoveToDeletedItems' })
        $delCount = ($del | Measure-Object Count -Sum).Sum
        if ($delCount -ge 100) {
            $byDay = $del | Group-Object { $_.Time.ToString('yyyy-MM-dd') } | Sort-Object Name | ForEach-Object { "$($_.Name): $(($_.Group | Measure-Object Count -Sum).Sum)" }
            Add-Finding 'Audit log' 'Mass deletion' 'Medium' "$delCount item(s) deleted" (Limit-List $byDay) 'Attackers delete bounce-backs, replies and security alerts. Check the deleted items.'
        }

        # Searches (attackers search for invoice/wire/payment)
        $search = @($ual | Where-Object { $_.Operation -match 'SearchQueryInitiated|SearchQueryPerformed' -and $_.Detail })
        if ($search) {
            $sev = 'Info'; if (($search.Detail -join ' ') -match $BecKeywords) { $sev = 'High' }
            Add-Finding 'Audit log' 'Mailbox / SharePoint searches' $sev "$($search.Count) search(es)" (Limit-List ($search | ForEach-Object { "$($_.Time.ToString('MM-dd HH:mm')) [$($_.IP)] $($_.Detail)" }) 15) 'Searches for payment or finance terms strongly suggest business email compromise.'
        }

        # File exfil
        $dl = @($ual | Where-Object { $_.Operation -match '^FileDownloaded$|^FileSyncDownloadedFull$' })
        if ($dl.Count -ge 200) {
            $top = $dl | Group-Object IP | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" }
            Add-Finding 'Audit log' 'Bulk file downloads' 'Medium' "$($dl.Count) file download(s) from SharePoint/OneDrive" (Limit-List $top) 'Check whether these downloads came from attacker IPs.'
        }

        # MailItemsAccessed by IP
        $mia = @($ual | Where-Object { $_.Operation -eq 'MailItemsAccessed' -and $_.IP })
        if ($mia) {
            $miaIPs = $mia | Group-Object IP | Sort-Object Count -Descending
            Add-Finding 'Audit log' 'MailItemsAccessed (by IP)' 'Info' "$($mia.Count) mail access record(s) from $(@($miaIPs).Count) IP(s)" (Limit-List ($miaIPs | ForEach-Object { "$($_.Name) x$(($_.Group | Measure-Object Count -Sum).Sum)" }) 15) 'Compare with sign-in IPs. Access from IPs with no matching sign-in can mean a stolen session token was replayed.'
        }

        # Operation summary
        $opSum = $ual | Group-Object Operation | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { "$($_.Name) x$($_.Count)" }
        Add-Finding 'Audit log' 'Operations summary' 'Info' "$($ual.Count) audit record(s)" (Limit-List $opSum 25)
    }
    catch { Write-Warn "Unified Audit Log: $($_.Exception.Message.Split([Environment]::NewLine)[0]) (needs the View-Only Audit Logs role, and auditing must be on)" }
}

# Fallback: rebuild sign-ins from UAL if Graph sign-ins unavailable
if ($signInSource -eq 'UAL') {
    foreach ($l in @($ual | Where-Object { $_.Operation -in 'UserLoggedIn', 'UserLoginFailed' })) {
        $signIns.Add([pscustomobject]@{
                Time = $l.Time; Type = 'UAL'; Success = ($l.Operation -eq 'UserLoggedIn'); ErrorCode = [int]$l.ErrorNum; Failure = $l.Detail
                IP = $l.IP; City = ''; State = ''; Country = ''; Lat = $null; Lon = $null; ASN = ''; App = $l.AppId; ClientApp = ''
                UserAgent = $l.UserAgent; OS = ''; Browser = ''; Managed = $null; Compliant = $null; AuthReq = ''; CAStatus = ''; Risk = ''; RiskEvents = ''; CorrId = ''
            })
    }
}

#endregion

#region ------------------------------------------------------------------ Sign-in analysis

Write-Step 'Analyzing sign-ins'
$si = @($signIns | Sort-Object Time)
$ok = @($si | Where-Object Success)
$fail = @($si | Where-Object { -not $_.Success })
$exp = @($ExpectedCountries | ForEach-Object { $_.ToUpper() })

if ($si.Count -eq 0) { Add-Finding 'Sign-ins' 'Sign-in data' 'Medium' 'No sign-in records found' "Source: $signInSource" 'Check licensing and the audit log, or widen -Days.' }
else {
    Add-Finding 'Sign-ins' 'Summary' 'Info' "$($si.Count) sign-in(s): $($ok.Count) success, $($fail.Count) failed (source: $signInSource)" ("Countries (success): " + (Limit-List ($ok | Where-Object Country | Group-Object Country | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) x$($_.Count)" })))

    # Foreign successful sign-ins
    $foreign = @($ok | Where-Object { $_.Country -and $exp -notcontains $_.Country.ToUpper() })
    if ($foreign) {
        $byIP = $foreign | Group-Object IP | ForEach-Object {
            $f = $_.Group | Sort-Object Time | Select-Object -First 1
            Add-TimelineEvent $f.Time 'Sign-in' "First successful sign-in from $($f.Country) ($($f.City))" "$($f.App) / $($f.ClientApp) / $($f.UserAgent)" $_.Name 'High'
            "$($_.Name) [$($f.City), $($f.Country), AS$($f.ASN)] x$($_.Count), first $($f.Time.ToString('yyyy-MM-dd HH:mm'))"
        }
        Add-Finding 'Sign-ins' 'Successful sign-ins outside expected countries' 'High' "$($foreign.Count) successful sign-in(s) from $(@($foreign.Country | Select-Object -Unique) -join ', ')" (Limit-List $byIP) 'Unless the user was travelling or on a VPN, assume the account is compromised. Revoke sessions and reset the password.'
    }
    else { Add-Finding 'Sign-ins' 'Foreign successful sign-ins' 'Pass' "All successful sign-ins from: $($exp -join ', ')" }

    # Impossible travel
    $geo = @($ok | Where-Object { $_.Lat -and $_.Lon } | Sort-Object Time)
    $travel = @()
    for ($i = 1; $i -lt $geo.Count; $i++) {
        $p = $geo[$i - 1]; $c = $geo[$i]
        if ($p.IP -eq $c.IP) { continue }
        $km = Get-DistanceKm $p.Lat $p.Lon $c.Lat $c.Lon
        if ($km -lt 500) { continue }
        $hrs = [Math]::Max(($c.Time - $p.Time).TotalHours, 0.01)
        if (($km / $hrs) -gt 900) {
            $travel += "$($p.Time.ToString('MM-dd HH:mm')) $($p.City),$($p.Country) -> $($c.Time.ToString('MM-dd HH:mm')) $($c.City),$($c.Country) ($([int]$km) km in $([Math]::Round($hrs,1)) h) [$($c.IP)]"
            if ($travel.Count -le 10) { Add-TimelineEvent $c.Time 'Sign-in' "Impossible travel from $($p.Country) to $($c.Country)" "$([int]$km) km in $([Math]::Round($hrs,1)) h" $c.IP 'High' }
        }
    }
    if ($travel) { Add-Finding 'Sign-ins' 'Impossible travel' 'High' "$($travel.Count) impossible-travel pair(s)" (Limit-List $travel 10) 'Could be a VPN or mobile carrier, but two far-apart locations at once is typical of a stolen session (AiTM phishing).' }

    # Legacy auth
    $legacyOk = @($ok | Where-Object { $LegacyClients -contains $_.ClientApp })
    if ($legacyOk) { Add-Finding 'Sign-ins' 'Legacy authentication (success)' 'High' "$($legacyOk.Count) successful legacy-auth sign-in(s)" (Limit-List ($legacyOk | Group-Object ClientApp, IP | ForEach-Object { "$($_.Name) x$($_.Count)" })) 'Legacy protocols get around MFA. Block them with Conditional Access or authentication policies.' }
    $legacyFail = @($fail | Where-Object { $LegacyClients -contains $_.ClientApp })
    if ($legacyFail.Count -ge 10) { Add-Finding 'Sign-ins' 'Legacy auth attempts' 'Medium' "$($legacyFail.Count) failed legacy-auth attempt(s)" (Limit-List ($legacyFail | Group-Object IP | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) x$($_.Count)" })) 'Password spraying usually goes through legacy endpoints.' }

    # Attack-tool user agents
    $uaHits = @($si | Where-Object { $_.UserAgent -match $SuspiciousUA })
    if ($uaHits) {
        $uaOk = @($uaHits | Where-Object Success)
        $sev = 'Medium'; if ($uaOk) { $sev = 'High' }
        foreach ($u in ($uaOk | Group-Object IP | ForEach-Object { $_.Group | Select-Object -First 1 })) { Add-TimelineEvent $u.Time 'Sign-in' "Sign-in with scripted user agent" $u.UserAgent $u.IP 'High' }
        Add-Finding 'Sign-ins' 'Scripted / attack-tool user agents' $sev "$($uaHits.Count) sign-in(s) ($($uaOk.Count) successful) from scripted clients" (Limit-List ($uaHits | Group-Object UserAgent | ForEach-Object { "$($_.Name) x$($_.Count)" }) 10) 'Agents like axios, python-requests and BAV2ROPC are common in AiTM and password-spray tools.'
    }

    # MFA fatigue / denied MFA
    $mfaFail = @($fail | Where-Object { $_.ErrorCode -eq 500121 })
    if ($mfaFail.Count -ge 3) { Add-Finding 'Sign-ins' 'MFA failures / push spam' 'High' "$($mfaFail.Count) failed MFA challenge(s) (500121)" (Limit-List ($mfaFail | Group-Object IP | ForEach-Object { "$($_.Name) x$($_.Count)" })) 'Repeated MFA prompts mean the attacker probably has the password. Reset it now and ask the user whether they approved any prompts.' }

    # Password failures / spray
    $pw = @($fail | Where-Object { $_.ErrorCode -in 50126, 50053, 50055 })
    if ($pw.Count -ge 10) { Add-Finding 'Sign-ins' 'Password failures' 'Medium' "$($pw.Count) bad-password/lockout failure(s)" (Limit-List ($pw | Group-Object IP | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) [$(($_.Group | Select-Object -First 1).Country)] x$($_.Count)" })) 'Check whether any of these IPs later signed in successfully.' }

    # Risky sign-ins
    $risky = @($si | Where-Object { $_.Risk -in 'medium', 'high' })
    if ($risky) { Add-Finding 'Sign-ins' 'Risky sign-ins (Entra ID Protection)' 'High' "$($risky.Count) medium/high-risk sign-in(s)" (Limit-List ($risky | ForEach-Object { "$($_.Time.ToString('MM-dd HH:mm')) $($_.IP) $($_.Country) [$($_.RiskEvents)] success=$($_.Success)" })) }

    # Single-factor success from public IPs outside expected countries already covered; note single-factor overall
    $sf = @($ok | Where-Object { $_.AuthReq -eq 'singleFactorAuthentication' -and $_.Type -eq 'Interactive' })
    if ($sf.Count -gt 0 -and $signInSource -eq 'Graph') { Add-Finding 'Sign-ins' 'Interactive sign-ins without MFA' 'Low' "$($sf.Count) interactive sign-in(s) satisfied by password only" (Limit-List ($sf | Group-Object IP | ForEach-Object { "$($_.Name) [$(($_.Group|Select-Object -First 1).Country)] x$($_.Count)" })) 'Require MFA for every sign-in with Conditional Access.' }

    # Mail access from IPs never seen signing in (token replay indicator)
    if ($signInSource -eq 'Graph' -and $ual) {
        $signIPs = @{}; foreach ($s in $ok) { if ($s.IP) { $signIPs[$s.IP] = 1 } }
        $orphan = @($ual | Where-Object { $_.Operation -eq 'MailItemsAccessed' -and $_.IP -and (Test-PublicIP $_.IP) -and -not $signIPs.ContainsKey($_.IP) } | Group-Object IP)
        if ($orphan) { Add-Finding 'Sign-ins' 'Mail accessed from IPs with no sign-in' 'Medium' "$($orphan.Count) IP(s) accessed mail with no matching successful sign-in" (Limit-List ($orphan | ForEach-Object { "$($_.Name) x$($_.Count)" })) 'Could be a replayed token, or just Microsoft/Outlook infrastructure IPs. Look these IPs up.' }
    }
}

#endregion

#region ------------------------------------------------------------------ Output

Write-Step 'Writing case files'
$tz = [TimeZoneInfo]::Local.DisplayName
$sortedF = @($script:Findings | Sort-Object { $script:Rank[$_.Severity] }, Area, Check)
$sortedT = @($script:Timeline | Sort-Object Time)

$byIPTable = @($si | Group-Object IP | ForEach-Object {
        $g = $_.Group | Sort-Object Time
        [pscustomobject]@{
            IP = $_.Name; Country = ($g | Where-Object Country | Select-Object -First 1).Country; City = ($g | Where-Object City | Select-Object -First 1).City
            ASN = ($g | Where-Object ASN | Select-Object -First 1).ASN; Success = @($g | Where-Object Success).Count; Failed = @($g | Where-Object { -not $_.Success }).Count
            FirstSeen = $g[0].Time; LastSeen = $g[-1].Time; Apps = (@($g.App | Select-Object -Unique) -join ', '); UserAgents = (@($g.UserAgent | Where-Object { $_ } | Select-Object -Unique | Select-Object -First 3) -join ' || ')
        }
    } | Sort-Object FirstSeen)

$si | Export-Csv (Join-Path $caseDir 'signins.csv') -NoTypeInformation -Encoding UTF8
$byIPTable | Export-Csv (Join-Path $caseDir 'signins_by_ip.csv') -NoTypeInformation -Encoding UTF8
$rulesOut | Export-Csv (Join-Path $caseDir 'inbox_rules.csv') -NoTypeInformation -Encoding UTF8
$dirAudits | Export-Csv (Join-Path $caseDir 'directory_audits.csv') -NoTypeInformation -Encoding UTF8
$methods | Export-Csv (Join-Path $caseDir 'mfa_methods.csv') -NoTypeInformation -Encoding UTF8
$grants | Export-Csv (Join-Path $caseDir 'app_consents.csv') -NoTypeInformation -Encoding UTF8
$trace | Export-Csv (Join-Path $caseDir 'message_trace_sent.csv') -NoTypeInformation -Encoding UTF8
$ual | Export-Csv (Join-Path $caseDir 'unified_audit_log.csv') -NoTypeInformation -Encoding UTF8
$sortedT | Export-Csv (Join-Path $caseDir 'timeline.csv') -NoTypeInformation -Encoding UTF8
$sortedF | Export-Csv (Join-Path $caseDir 'findings.csv') -NoTypeInformation -Encoding UTF8

$u = $UserPrincipalName
$containment = @"
# ---- Containment (review before running; nothing below was executed) ----
# 1. Block sign-in and kill all sessions/refresh tokens
Update-MgUser -UserId '$u' -AccountEnabled:`$false
Revoke-MgUserSignInSession -UserId '$u'
# 2. Reset the password (and on-prem AD too if synced: $([bool]$user.onPremisesSyncEnabled))
# 3. Remove mailbox forwarding
Set-Mailbox -Identity '$u' -ForwardingSmtpAddress `$null -ForwardingAddress `$null -DeliverToMailboxAndForward `$false
# 4. Export and disable suspicious inbox rules (see inbox_rules.csv)
Get-InboxRule -Mailbox '$u' -IncludeHidden | Export-Clixml '.\inbox_rules_evidence.xml'
$((@($rulesOut | Where-Object { $_.Severity -in 'High','Medium' }) | ForEach-Object { "Disable-InboxRule -Identity '$($_.RuleId)' -Confirm:`$false" }) -join "`n")
# 5. Remove unrecognized MFA methods (Entra portal > Users > $u > Authentication methods)
# 6. Remove malicious app consents: Get-MgUserOauth2PermissionGrant -UserId '$u' | Remove-MgOauth2PermissionGrant
# 7. Remove unknown mobile devices: Get-MobileDevice -Mailbox '$u' | Remove-MobileDevice
# 8. Check other users for the same attacker IPs (see signins_by_ip.csv), then re-enable the account once it is clean
"@
Set-Content (Join-Path $caseDir 'containment_commands.ps1') $containment -Encoding UTF8

function H([object]$s) { [System.Net.WebUtility]::HtmlEncode([string]$s) }
$col = @{ High = '#c0392b'; Medium = '#d68910'; Low = '#2471a3'; Info = '#7f8c8d'; Pass = '#1e8449' }
$cards = foreach ($s in 'High', 'Medium', 'Low', 'Info', 'Pass') { "<div class='card' style='border-top:4px solid $($col[$s])'><div class='n'>$(@($sortedF | Where-Object Severity -eq $s).Count)</div>$s</div>" }
$fRows = foreach ($f in $sortedF) { "<tr><td><span class='sev' style='background:$($col[$f.Severity])'>$($f.Severity)</span></td><td>$(H $f.Area)</td><td>$(H $f.Check)</td><td>$(H $f.Result)</td><td class='m'>$(H $f.Detail)</td><td>$(H $f.Recommendation)</td></tr>" }
$tRows = foreach ($t in $sortedT) { $sc = if ($col.ContainsKey($t.Severity)) { $col[$t.Severity] } else { '#7f8c8d' }; "<tr><td class='m'>$(H $t.Time.ToString('yyyy-MM-dd HH:mm:ss'))</td><td><span class='sev' style='background:$sc'>$($t.Severity)</span></td><td>$(H $t.Source)</td><td>$(H $t.Event)</td><td class='m'>$(H $t.IP)</td><td class='m'>$(H $t.Detail)</td></tr>" }
$ipRows = foreach ($r in ($byIPTable | Sort-Object Success -Descending | Select-Object -First 50)) { $hl = if ($r.Country -and $exp -notcontains $r.Country.ToUpper() -and $r.Success -gt 0) { " style='background:#fdecea'" } else { '' }; "<tr$hl><td class='m'>$(H $r.IP)</td><td>$(H $r.City) $(H $r.Country)</td><td>$(H $r.ASN)</td><td>$($r.Success)</td><td>$($r.Failed)</td><td class='m'>$(H $r.FirstSeen)</td><td class='m'>$(H $r.LastSeen)</td><td>$(H $r.Apps)</td></tr>" }
$rRows = foreach ($r in $rulesOut) { "<tr><td><span class='sev' style='background:$($col[$r.Severity])'>$($r.Severity)</span></td><td>$(H $r.Name)</td><td>$($r.Enabled)</td><td>$(H $r.Flags)</td><td class='m'>$(H $r.Description)</td></tr>" }
$notesHtml = if ($script:Notes.Count) { "<div class='note'><b>Collection notes:</b><ul>" + (($script:Notes | ForEach-Object { "<li>$(H $_)</li>" }) -join '') + '</ul></div>' } else { '' }

$html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>O365 Investigation - $(H $u)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;background:#f6f7f9}h1{margin:0}h2{margin-top:32px;border-bottom:2px solid #2c3e50;padding-bottom:4px}
.meta{color:#555;margin:6px 0 16px}.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:#fff;padding:10px 20px;border-radius:6px;text-align:center;min-width:80px;box-shadow:0 1px 3px rgba(0,0,0,.08)}.n{font-size:26px;font-weight:600}
table{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-top:8px}th,td{padding:7px 9px;border-bottom:1px solid #eee;text-align:left;vertical-align:top;font-size:13px}
th{background:#2c3e50;color:#fff}.sev{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600}.m{font-family:Consolas,monospace;font-size:12px;word-break:break-word;max-width:560px}
.note{background:#fff8e1;border-left:4px solid #d68910;padding:8px 14px;margin:12px 0}pre{background:#1e1e1e;color:#ddd;padding:14px;border-radius:6px;overflow:auto;font-size:12px}
.warn{color:#a00;font-size:12px}
</style></head><body>
<h1>O365 Investigation: $(H $user.displayName) &lt;$(H $u)&gt;</h1>
<div class="meta">Tenant $(H $tenantLabel) &middot; Window $($start.ToString('yyyy-MM-dd HH:mm')) to $($end.ToString('yyyy-MM-dd HH:mm')) &middot; Times in $(H $tz) &middot; Expected countries: $(H ($exp -join ', ')) &middot; Sign-in source: $signInSource &middot; v$O365InvVersion</div>
<div class="warn">This report contains personal data. Store it in a restricted location and delete it when the case closes.</div>
$notesHtml
<div class="cards">$($cards -join '')</div>
<h2>Findings</h2><table><tr><th>Severity</th><th>Area</th><th>Check</th><th>Result</th><th>Detail</th><th>Recommendation</th></tr>$($fRows -join "`n")</table>
<h2>Timeline of notable events</h2><table><tr><th>Time</th><th>Sev</th><th>Source</th><th>Event</th><th>IP</th><th>Detail</th></tr>$($tRows -join "`n")</table>
<h2>Sign-ins by IP (top 50; red = success outside expected countries)</h2><table><tr><th>IP</th><th>Location</th><th>ASN</th><th>OK</th><th>Fail</th><th>First seen</th><th>Last seen</th><th>Apps</th></tr>$($ipRows -join "`n")</table>
<h2>Inbox rules</h2><table><tr><th>Sev</th><th>Name</th><th>Enabled</th><th>Flags</th><th>Description</th></tr>$($rRows -join "`n")</table>
<h2>Containment commands (not executed)</h2><pre>$(H $containment)</pre>
<p class="meta">Full data: signins.csv, signins_by_ip.csv, unified_audit_log.csv, inbox_rules.csv, directory_audits.csv, mfa_methods.csv, app_consents.csv, message_trace_sent.csv, timeline.csv</p>
</body></html>
"@
$reportPath = Join-Path $caseDir 'report.html'
Set-Content $reportPath $html -Encoding UTF8

Write-Host ''
$cm = @{ High = 'Red'; Medium = 'Yellow'; Low = 'Cyan' }
foreach ($f in ($sortedF | Where-Object { $_.Severity -in 'High', 'Medium' })) { Write-Host ("  [{0,-6}] {1,-10} {2}: {3}" -f $f.Severity, $f.Area, $f.Check, $f.Result) -ForegroundColor $cm[$f.Severity] }
$hc = @($sortedF | Where-Object Severity -eq 'High').Count
Write-Host ''
if ($hc -gt 0) { Write-Host "  VERDICT: $hc High finding(s). Treat the account as likely compromised. See containment_commands.ps1" -ForegroundColor Red }
else { Write-Host '  VERDICT: No High findings. Review the Medium items and the timeline before closing.' -ForegroundColor Green }
Write-Host "  Case folder: $caseDir" -ForegroundColor White
Write-Host '  Note: the report contains personal data. Store it securely.' -ForegroundColor DarkYellow
Write-Host ''
try { Invoke-Item $reportPath } catch {}

#endregion
