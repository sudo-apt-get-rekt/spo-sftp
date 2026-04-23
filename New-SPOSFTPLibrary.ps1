#Requires -Modules PnP.PowerShell
<#
.SYNOPSIS
    Provisions a SharePoint Communication site and a RBAC-controlled document library for an SFTP vendor integration.

.DESCRIPTION
    Creates a Communication site (if it does not exist), then creates a document library within it (if it does
    not exist). Immediately after creation the library's permission inheritance is broken (clean slate — no
    SharePoint default groups) and two Entra Dynamic Security Groups are granted explicit access:
        - ReadGroupId  → "Read" permission level
        - RwGroupId    → "Contribute" permission level

    The script is idempotent:
        - If the site already exists, site creation is skipped and the script continues.
        - If the library already exists, the script exits cleanly without modifying permissions.

.PARAMETER SiteName
    Display name for the SharePoint Communication site (e.g. "Vendor ACME").

.PARAMETER SiteAlias
    URL slug for the site (e.g. "vendor-acme").
    Final site URL will be: https://<TenantName>.sharepoint.com/sites/<SiteAlias>

.PARAMETER LibraryName
    Display name for the document library to create (e.g. "ACMEData").

.PARAMETER ReadGroupId
    Object ID (GUID) of the Entra security group to grant Read access.

.PARAMETER RwGroupId
    Object ID (GUID) of the Entra security group to grant Contribute (Read/Write) access.

.PARAMETER ConfigPath
    Path to the JSON configuration file. Defaults to config.json in the same directory as this script.

.EXAMPLE
    .\New-SPOSFTPLibrary.ps1 `
        -SiteName    "Vendor ACME" `
        -SiteAlias   "vendor-acme" `
        -LibraryName "ACMEData" `
        -ReadGroupId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" `
        -RwGroupId   "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $SiteName,
    [Parameter(Mandatory)] [string] $SiteAlias,
    [Parameter(Mandatory)] [string] $LibraryName,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $ReadGroupId,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string] $RwGroupId,
    [string] $ConfigPath = "$PSScriptRoot/config.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── Helpers ──────────────────────────────────────────────────────────────────

function Write-Step {
    param([string]$Message)
    Write-Host "  $Message" -ForegroundColor Cyan
}

function Write-Skip {
    param([string]$Message)
    Write-Host "  [SKIP] $Message" -ForegroundColor Yellow
}

function Write-Done {
    param([string]$Message)
    Write-Host "  [OK]   $Message" -ForegroundColor Green
}

function Write-Section {
    param([string]$Title)
    Write-Host "`n── $Title " -ForegroundColor White
}

function Connect-SPO {
    param([string]$Url, [hashtable]$Auth)
    Connect-PnPOnline `
        -Url                 $Url `
        -ClientId            $Auth.ClientId `
        -Tenant              $Auth.TenantId `
        -CertificatePath     $Auth.CertificatePath `
        -CertificatePassword $Auth.CertSecure `
        -ErrorAction Stop
}

function Resolve-EntraGroupPrincipal {
    <#
        Ensures an Entra security group is present in the site's User Information List and returns
        the resolved principal. The claims login format for Entra groups in SharePoint Online is:
            c:0t.c|tenant|{objectId}
    #>
    param([string]$ObjectId)
    $loginName = "c:0t.c|tenant|$ObjectId"
    $principal = Get-PnPUser -Identity $loginName -ErrorAction SilentlyContinue
    if (-not $principal) {
        Write-Step "Provisioning principal for group $ObjectId in site user list..."
        $principal = New-PnPUser -LoginName $loginName
    }
    return $principal
}

# ── Step 1: Load & validate config ───────────────────────────────────────────

Write-Section "Step 1: Loading configuration"

if (-not (Test-Path $ConfigPath)) {
    throw "Config file not found: $ConfigPath`nCopy config.example.json to config.json and populate your values."
}

$cfg = Get-Content -Raw $ConfigPath | ConvertFrom-Json

foreach ($field in @('TenantId','TenantName','ClientId','CertificatePath','CertificatePassword','SiteOwnerEmail')) {
    if ([string]::IsNullOrWhiteSpace($cfg.$field)) {
        throw "Required config field '$field' is missing or empty in $ConfigPath"
    }
}

if (-not (Test-Path $cfg.CertificatePath)) {
    throw "Certificate not found at path: $($cfg.CertificatePath)"
}

$auth = @{
    TenantId        = $cfg.TenantId
    ClientId        = $cfg.ClientId
    CertificatePath = $cfg.CertificatePath
    CertSecure      = (ConvertTo-SecureString $cfg.CertificatePassword -AsPlainText -Force)
}

$siteUrl  = "https://$($cfg.TenantName).sharepoint.com/sites/$SiteAlias"
$adminUrl = "https://$($cfg.TenantName)-admin.sharepoint.com"

Write-Done "Config loaded. Site URL: $siteUrl"

# ── Step 2: Connect to SharePoint Admin ──────────────────────────────────────

Write-Section "Step 2: Connecting to SharePoint Admin"
Write-Step "Connecting to $adminUrl..."

try {
    Connect-SPO -Url $adminUrl -Auth $auth
    Write-Done "Connected to admin endpoint."
} catch {
    throw "Failed to connect to SharePoint Admin ($adminUrl): $_"
}

# ── Step 3: Check / create site ──────────────────────────────────────────────

Write-Section "Step 3: SharePoint site"

$siteCreated = $false
try {
    $existingSite = Get-PnPTenantSite -Url $siteUrl -ErrorAction SilentlyContinue
} catch {
    $existingSite = $null
}

if ($existingSite) {
    Write-Skip "Site already exists — skipping creation: $siteUrl"
} else {
    Write-Step "Creating Communication site '$SiteName' at $siteUrl..."
    try {
        New-PnPSite `
            -Type   CommunicationSite `
            -Title  $SiteName `
            -Url    $siteUrl `
            -Owner  $cfg.SiteOwnerEmail `
            -Wait `
            -ErrorAction Stop
        $siteCreated = $true
        Write-Done "Site created: $siteUrl"
    } catch {
        throw "Failed to create site '$SiteName': $_"
    }
}

# ── Step 4: Reconnect to site ─────────────────────────────────────────────────

Write-Section "Step 4: Connecting to site"
Write-Step "Connecting to $siteUrl..."

try {
    Connect-SPO -Url $siteUrl -Auth $auth
    Write-Done "Connected to site."
} catch {
    throw "Failed to connect to site ($siteUrl): $_"
}

# ── Step 5: Check / create document library ───────────────────────────────────

Write-Section "Step 5: Document library"

$existingList = Get-PnPList -Identity $LibraryName -ErrorAction SilentlyContinue

if ($existingList) {
    Write-Skip "Library '$LibraryName' already exists — nothing to do."
    Write-Host "`nProcess complete (library pre-existed; permissions were not modified).`n" -ForegroundColor Yellow
    Disconnect-PnPOnline
    exit 0
}

Write-Step "Creating document library '$LibraryName'..."
try {
    New-PnPList -Title $LibraryName -Template DocumentLibrary -ErrorAction Stop | Out-Null
    Write-Done "Library '$LibraryName' created."
} catch {
    throw "Failed to create library '$LibraryName': $_"
}

# ── Step 6: Break permission inheritance (clean slate) ────────────────────────

Write-Section "Step 6: Breaking permission inheritance"
Write-Step "Loading library and breaking inheritance..."

try {
    $list = Get-PnPList -Identity $LibraryName -ErrorAction Stop

    # BreakRoleInheritance($copyRoleAssignments, $clearSubscopes)
    #   $false → do NOT copy parent permissions (clean slate)
    #   $true  → clear any child scope overrides
    $list.BreakRoleInheritance($false, $true)
    Invoke-PnPQuery

    Write-Done "Inheritance broken — library has a clean permission slate (no role assignments)."
} catch {
    throw "Failed to break permission inheritance on '$LibraryName': $_"
}

# ── Step 7: Resolve Entra group principals ────────────────────────────────────

Write-Section "Step 7: Resolving Entra group principals"

try {
    Write-Step "Resolving Read group ($ReadGroupId)..."
    $readPrincipal = Resolve-EntraGroupPrincipal -ObjectId $ReadGroupId
    Write-Done "Read group principal: $($readPrincipal.LoginName)"

    Write-Step "Resolving Read/Write group ($RwGroupId)..."
    $rwPrincipal = Resolve-EntraGroupPrincipal -ObjectId $RwGroupId
    Write-Done "Read/Write group principal: $($rwPrincipal.LoginName)"
} catch {
    throw "Failed to resolve Entra group principal: $_"
}

# ── Step 8: Assign permissions ────────────────────────────────────────────────

Write-Section "Step 8: Assigning permissions"

try {
    Write-Step "Granting 'Read' to Read group..."
    Set-PnPListPermission -Identity $LibraryName -User $readPrincipal.LoginName -AddRole "Read" -ErrorAction Stop
    Write-Done "Read group → Read"

    Write-Step "Granting 'Contribute' to Read/Write group..."
    Set-PnPListPermission -Identity $LibraryName -User $rwPrincipal.LoginName -AddRole "Contribute" -ErrorAction Stop
    Write-Done "Read/Write group → Contribute"
} catch {
    throw "Failed to assign permissions on '$LibraryName': $_"
}

# ── Summary ───────────────────────────────────────────────────────────────────

Write-Host "`n════════════════════════════════════════" -ForegroundColor Green
Write-Host "  Provisioning complete" -ForegroundColor Green
Write-Host "════════════════════════════════════════" -ForegroundColor Green

$summary = [ordered]@{
    "Site"              = $siteUrl
    "Site created"      = if ($siteCreated) { "Yes" } else { "No (pre-existed)" }
    "Library"           = $LibraryName
    "Inheritance"       = "Broken (clean slate)"
    "Read group"        = "$ReadGroupId → Read"
    "Read/Write group"  = "$RwGroupId → Contribute"
}

foreach ($key in $summary.Keys) {
    Write-Host ("  {0,-20} {1}" -f "$key:", $summary[$key])
}

Write-Host ""

Disconnect-PnPOnline
