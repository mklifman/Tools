<#
.SYNOPSIS
    Power Platform Security Assessment Script
    Automated security assessment based on Zero Trust, Microsoft Best Practices & CISA guidelines

.DESCRIPTION
    This script performs a comprehensive security assessment of a Microsoft Power Platform tenant.
    It evaluates the following domains:
      1.  Tenant & Environment Strategy (incl. Copilot/AI, guest makers, billing, routing)
      2.  Data Loss Prevention (DLP) policies
      3.  Connector & access management
      4.  Identity & Access Management (IAM)
      5.  Administration & Governance settings
      6.  Audit, Monitoring & Compliance
      7.  Managed Environments (incl. IP Firewall, sharing limits, solution checker)
      8.  Dataverse Security & Auditing
      9.  Conditional Access & Identity Security
      10. Power Platform Admin Center Security Score & Recommendations

    Based on:
      - Microsoft Power Platform Security Checklist (learn.microsoft.com)
      - Zero Trust Framework (Verify Explicitly | Least Privilege | Assume Breach)
      - CISA M365 Power Platform Guidance
      - Power Platform Well-Architected Security Pillars
      - CoE Starter Kit best practices

.PREREQUISITES
    - PowerShell 5.1 (Windows)
    - Modules: Microsoft.PowerApps.Administration.PowerShell
               Microsoft.PowerApps.PowerShell
    - Role: Power Platform Administrator or Global Administrator

.PARAMETER TenantId
    (Mandatory) The Azure AD Tenant ID (GUID) of the tenant to assess.
    Example: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

.PARAMETER ExportHTML
    Generate an HTML report saved to OutputPath.

.PARAMETER OutputPath
    Directory to save the HTML/CSV report. Defaults to the script directory.

.PARAMETER SkipModuleCheck
    Skip the module installation/version check at startup.

.PARAMETER SkipConnect
    Skip the interactive login step (use when already connected via Add-PowerAppsAccount).

.PARAMETER Endpoint
    Power Platform cloud endpoint. Valid values: prod, usgov, usgovhigh, dod, china. Default: prod.

.AUTHOR
    Power Platform Security Assessment v1.0 | Zero Trust Edition

.EXAMPLE
    # Basic (interactive login)
    .\Invoke-PowerPlatformSecurityAssessment.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

    # With HTML report (saved in the script directory by default)
    .\Invoke-PowerPlatformSecurityAssessment.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" -ExportHTML

    # With HTML report in a specific directory
    .\Invoke-PowerPlatformSecurityAssessment.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" -ExportHTML -OutputPath "C:\Reports"

    # Skip module check
    .\Invoke-PowerPlatformSecurityAssessment.ps1 -TenantId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" -SkipModuleCheck

    # Retrieve results after completion
    $PPAssessmentResults | Where-Object { $_.Status -eq "Fail" } | Select CheckId, Title, Recommendation
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string]$TenantId,
    [switch]$ExportHTML,
    [string]$OutputPath = $PSScriptRoot,
    [switch]$SkipModuleCheck,
    [switch]$SkipConnect,
    [ValidateSet("prod","usgov","usgovhigh","dod","china")]
    [string]$Endpoint = "prod"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

#region ─── CONFIGURATION & CONSTANTS ──────────────────────────────────────────

$Script:Version      = "2.0.0"
$Script:AssessmentId = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()
$Script:TenantId     = $TenantId
$Script:StartTime    = Get-Date
$Script:Findings     = [System.Collections.Generic.List[PSCustomObject]]::new()
$Script:Score        = @{ Pass = 0; Warn = 0; Fail = 0; Info = 0; Total = 0 }
$Script:ImpactScore  = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }

# Color codes for console output
$C = @{
    Header  = "Cyan"
    Pass    = "Green"
    Warn    = "Yellow"
    Fail    = "Red"
    Info    = "DarkGray"
    Section = "Magenta"
    Reset   = "White"
}

# Impact / Priority labels (based on Zero Trust risk classification)
$IMPACT = @{
    Critical = "🔴 CRITICAL"
    High     = "🟠 HIGH"
    Medium   = "🟡 MEDIUM"
    Low      = "🟢 LOW"
    Info     = "🔵 INFO"
}

#endregion

#region ─── HELPER FUNCTIONS ─────────────────────────────────────────────────

function Write-Banner {
    Clear-Host
    $banner = @"
╔══════════════════════════════════════════════════════════════════════════════╗
║          POWER PLATFORM SECURITY ASSESSMENT  ║  Zero Trust Edition          ║
║                    Assessment ID: $($Script:AssessmentId)                              ║
║       Based on: Microsoft Docs | CISA | Zero Trust Framework               ║
╚══════════════════════════════════════════════════════════════════════════════╝
"@
    Write-Host $banner -ForegroundColor Cyan
    Write-Host "  Start: $($Script:StartTime.ToString('dd-MM-yyyy HH:mm:ss'))  |  Endpoint: $Endpoint`n" -ForegroundColor DarkGray
}

function Write-SectionHeader {
    param([string]$Title, [string]$Icon = "►")
    Write-Host "`n$Icon  $Title" -ForegroundColor $C.Section
    Write-Host ("─" * 70) -ForegroundColor DarkGray
}

function Add-Finding {
    param(
        [string]$CheckId,
        [string]$Category,
        [string]$Title,
        [string]$Status,       # Pass | Warn | Fail | Info
        [string]$Impact,       # Critical | High | Medium | Low | Info
        [string]$Details,
        [string]$Recommendation,
        [string]$Reference = ""
    )

    $finding = [PSCustomObject]@{
        CheckId        = $CheckId
        Category       = $Category
        Title          = $Title
        Status         = $Status
        Impact         = $Impact
        Details        = $Details
        Recommendation = $Recommendation
        Reference      = $Reference
        Timestamp      = (Get-Date -Format "HH:mm:ss")
    }

    $Script:Findings.Add($finding)
    $Script:Score[$Status]++
    $Script:Score.Total++
    if ($Status -in @("Fail", "Warn")) {
        $Script:ImpactScore[$Impact]++
    }

    # Console output
    $icon = switch ($Status) {
        "Pass" { "  ✅" }
        "Warn" { "  ⚠️ " }
        "Fail" { "  ❌" }
        "Info" { "  ℹ️ " }
    }
    $color = $C[$Status]
    $impactLabel = $IMPACT[$Impact]

    Write-Host "$icon [$CheckId] $Title" -ForegroundColor $color -NoNewline
    Write-Host "  $impactLabel" -ForegroundColor DarkGray
    if ($Status -in @("Fail","Warn") -and $Details) {
        Write-Host "       └─ $Details" -ForegroundColor DarkGray
    }
}

function Get-SafeData {
    param([ScriptBlock]$ScriptBlock, $Default = $null)
    try { & $ScriptBlock } catch { $Default }
}

#endregion

#region ─── MODULE CHECK & CONNECTION ────────────────────────────────────────

function Initialize-Modules {
    Write-SectionHeader "Checking required modules" "📦"

    # PowerShell module must be loaded first so its Microsoft.Identity.Client DLL
    # wins the Add-Type race and Administration.PowerShell reuses the same assembly.
    $required = @(
        "Microsoft.PowerApps.PowerShell",
        "Microsoft.PowerApps.Administration.PowerShell"
    )

    foreach ($mod in $required) {
        $installed = Get-Module -ListAvailable -Name $mod
        if (-not $installed) {
            Write-Host "  ⚙️  Module not found: $mod. Installing..." -ForegroundColor Yellow
            try {
                Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
                Write-Host "  ✅ $mod installed." -ForegroundColor Green
            } catch {
                Write-Host "  ❌ Installation failed for $mod. Run manually: Install-Module -Name $mod" -ForegroundColor Red
                exit 1
            }
        } else {
            Write-Host "  ✅ $mod available (v$($installed[0].Version))" -ForegroundColor Green
        }

        # Suppress Add-Type assembly-already-loaded errors that occur when
        # Administration.PowerShell tries to load a different MSAL version.
        $null = Import-Module $mod -Force -DisableNameChecking `
            -WarningAction SilentlyContinue `
            -ErrorAction SilentlyContinue 2>&1

        # Verify the module actually loaded. If not (e.g. OneDrive cloud-only files not
        # physically present on disk), uninstall and reinstall to force a fresh download.
        if (-not (Get-Module -Name $mod)) {
            Write-Host "  ⚠️  $mod could not be loaded (possible OneDrive sync issue). Reinstalling..." -ForegroundColor Yellow
            Uninstall-Module -Name $mod -AllVersions -Force -ErrorAction SilentlyContinue
            try {
                Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
                $null = Import-Module $mod -Force -DisableNameChecking `
                    -WarningAction SilentlyContinue `
                    -ErrorAction SilentlyContinue 2>&1
                if (-not (Get-Module -Name $mod)) { throw "Module still not loaded after reinstall." }
                Write-Host "  ✅ $mod reinstalled and loaded." -ForegroundColor Green
            } catch {
                Write-Host "  ❌ Loading failed for ${mod}: $_" -ForegroundColor Red
                exit 1
            }
        }
    }
}

function Connect-ToPowerPlatform {
    Write-SectionHeader "Connecting to Power Platform tenant" "🔐"
    Write-Host "  A sign-in window will appear. Use a Global Admin or Power Platform Admin account." -ForegroundColor Yellow
    try {
        Add-PowerAppsAccount -Endpoint $Endpoint -TenantID $TenantId -ErrorAction Stop
        Write-Host "  ✅ Connection successful." -ForegroundColor Green
    } catch {
        Write-Host "  ❌ Connection failed: $_" -ForegroundColor Red
        exit 1
    }
}

#endregion

#region ─── CHECK 1: TENANT & ENVIRONMENT STRATEGY ──────────────────────────

function Test-TenantAndEnvironments {
    Write-SectionHeader "DOMAIN 1 — Tenant & Environment Strategy" "🏢"

    # 1.1 Environment inventory
    $environments = Get-SafeData { Get-AdminPowerAppEnvironment } -Default @()
    $envCount = ($environments | Measure-Object).Count
    $defaultEnv = $environments | Where-Object { $_.IsDefault -eq $true }
    $prodEnvs = $environments | Where-Object { $_.EnvironmentType -eq "Production" }
    $trialEnvs = $environments | Where-Object { $_.EnvironmentType -eq "Trial" }
    $developerEnvs = $environments | Where-Object { $_.EnvironmentType -eq "Developer" }

    Add-Finding -CheckId "ENV-01" -Category "Environments" `
        -Title "Environment inventory ($envCount environments)" `
        -Status "Info" -Impact "Info" `
        -Details "Production: $(@($prodEnvs).Count) | Trial: $(@($trialEnvs).Count) | Developer: $(@($developerEnvs).Count)" `
        -Recommendation "Periodically inventory all environments and remove unmanaged ones." `
        -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/environment-strategy"

    # 1.2 Trial environments — risk of DLP bypass
    if (@($trialEnvs).Count -gt 0) {
        Add-Finding -CheckId "ENV-02" -Category "Environments" `
            -Title "Trial environments present ($(@($trialEnvs).Count))" `
            -Status "Warn" -Impact "Medium" `
            -Details "Trial environments can bypass DLP policies if not included in the tenant-wide policy." `
            -Recommendation "Restrict trial environment creation via Tenant Settings. See: Set-TenantSettings." `
            -Reference "https://www.cisa.gov/resources-tools/services/m365-power-platform"
    } else {
        Add-Finding -CheckId "ENV-02" -Category "Environments" `
            -Title "No trial environments found" `
            -Status "Pass" -Impact "Medium" `
            -Details "No active trial environments found." `
            -Recommendation "" -Reference ""
    }

    # 1.3 Retrieve tenant settings
    $tenantSettings = Get-SafeData { Get-TenantSettings } -Default $null

    # 1.4 Environment creation restricted?
    if ($tenantSettings) {
        $envCreationRestricted = $tenantSettings.powerPlatform.environments.DisableEnvironmentCreationByNonAdminUsers
        if ($envCreationRestricted -eq $true) {
            Add-Finding -CheckId "ENV-03" -Category "Tenant Settings" `
                -Title "Environment creation restricted to admins" `
                -Status "Pass" -Impact "High" `
                -Details "Only administrators can create new environments." `
                -Recommendation "" -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"
        } else {
            Add-Finding -CheckId "ENV-03" -Category "Tenant Settings" `
                -Title "All users can create environments" `
                -Status "Fail" -Impact "High" `
                -Details "Users without an admin role can create environments, potentially without DLP policies." `
                -Recommendation 'Run: $s=Get-TenantSettings; $s.powerPlatform.environments.DisableEnvironmentCreationByNonAdminUsers=$true; Set-TenantSettings -RequestBody $s' `
                -Reference "https://www.cisa.gov/resources-tools/services/m365-power-platform"
        }

        # 1.5 Trial environments restricted?
        $trialRestricted = $tenantSettings.powerPlatform.environments.DisableTrialEnvironmentCreationByNonAdminUsers
        if ($trialRestricted -eq $true) {
            Add-Finding -CheckId "ENV-04" -Category "Tenant Settings" `
                -Title "Trial environment creation restricted to admins" `
                -Status "Pass" -Impact "Medium" `
                -Details "Only administrators can create trial environments." `
                -Recommendation "" -Reference ""
        } else {
            Add-Finding -CheckId "ENV-04" -Category "Tenant Settings" `
                -Title "Users can create trial environments" `
                -Status "Warn" -Impact "Medium" `
                -Details "Trial environments can be created by non-administrators, which may cause governance issues." `
                -Recommendation 'Run: $s=Get-TenantSettings; $s.powerPlatform.environments.DisableTrialEnvironmentCreationByNonAdminUsers=$true; Set-TenantSettings -RequestBody $s' `
                -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"
        }

        # 1.6 Share with Everyone disabled?
        $shareEveryoneDisabled = $tenantSettings.powerPlatform.powerApps.DisableShareWithEveryone
        if ($shareEveryoneDisabled -eq $true) {
            Add-Finding -CheckId "IAM-01" -Category "Access Management" `
                -Title "'Share with Everyone' disabled" `
                -Status "Pass" -Impact "High" `
                -Details "Apps cannot be shared with the entire tenant ('Everyone') group. This prevents accidental over-exposure of apps and data to all users including guests." `
                -Recommendation "Maintain this setting via: `$s=Get-TenantSettings; `$s.powerPlatform.powerApps.disableShareWithEveryone=`$true; Set-TenantSettings -RequestBody `$s" `
                -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
        } else {
            Add-Finding -CheckId "IAM-01" -Category "Access Management" `
                -Title "'Share with Everyone' is ENABLED" `
                -Status "Fail" -Impact "High" `
                -Details "Apps can be shared with all users including guests — this is a significant over-exposure risk." `
                -Recommendation 'Run: $s=Get-TenantSettings; $s.powerPlatform.powerApps.disableShareWithEveryone=$true; Set-TenantSettings -RequestBody $s' `
                -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
        }

        # 1.7 Power Pages creation restricted?
        $ppagesDisabled = $tenantSettings.powerPlatform.powerPages.DisablePortalsCreationByNonAdminUsers
        if ($ppagesDisabled -eq $true) {
            Add-Finding -CheckId "ENV-05" -Category "Tenant Settings" `
                -Title "Power Pages creation restricted to admins" `
                -Status "Pass" -Impact "Medium" -Details "" -Recommendation "" -Reference ""
        } else {
            Add-Finding -CheckId "ENV-05" -Category "Tenant Settings" `
                -Title "Users can create Power Pages portals" `
                -Status "Warn" -Impact "Medium" `
                -Details "Externally accessible portals can be created without admin approval." `
                -Recommendation "Restrict Power Pages creation via Tenant Settings." `
                -Reference "https://learn.microsoft.com/power-platform/admin/powerapps-powershell"
        }

        # 1.8 Guest users as app makers
        $guestsMake = $tenantSettings.powerPlatform.powerApps.enableGuestsToMake
        if ($guestsMake -eq $true) {
            Add-Finding -CheckId "TEN-02" -Category "Tenant Settings" `
                -Title "Guest users can create apps (ENABLED)" `
                -Status "Fail" -Impact "High" `
                -Details "External B2B guest users are allowed to create Power Apps in your tenant — significantly increases the attack surface." `
                -Recommendation '$s=Get-TenantSettings; $s.powerPlatform.powerApps.enableGuestsToMake=$false; Set-TenantSettings -RequestBody $s' `
                -Reference "https://learn.microsoft.com/power-platform/admin/powerapps-powershell"
        } else {
            Add-Finding -CheckId "TEN-02" -Category "Tenant Settings" `
                -Title "Guest users are not allowed to create apps" `
                -Status "Pass" -Impact "High" `
                -Details "External B2B guest users are blocked from creating Power Apps. This reduces the attack surface and aligns with Zero Trust least-privilege principles." `
                -Recommendation "Continue to enforce this setting via: `$s=Get-TenantSettings; `$s.powerPlatform.powerApps.enableGuestsToMake=`$false; Set-TenantSettings -RequestBody `$s" `
                -Reference "https://learn.microsoft.com/power-platform/admin/powerapps-powershell"
        }

        # 1.9 Copilot / AI settings
        $copilotDisabled = $tenantSettings.powerPlatform.intelligence.disableCopilot
        if ($copilotDisabled -eq $true) {
            Add-Finding -CheckId "AI-01" -Category "Copilot & AI" `
                -Title "Copilot in Power Platform disabled" `
                -Status "Pass" -Impact "Medium" `
                -Details "Copilot AI features are disabled — data sharing with Microsoft AI services is restricted." `
                -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/admin/geographical-availability-copilot"
        } else {
            Add-Finding -CheckId "AI-01" -Category "Copilot & AI" `
                -Title "Copilot in Power Platform enabled" `
                -Status "Info" -Impact "Medium" `
                -Details "Copilot AI features are active. Ensure this complies with your privacy policy and data residency requirements." `
                -Recommendation "Review Copilot governance: Admin Center > Copilot. Disable if there is a data leakage risk." `
                -Reference "https://learn.microsoft.com/power-platform/admin/geographical-availability-copilot"
        }

        $openAiBotPublishing = $tenantSettings.powerPlatform.intelligence.enableOpenAiBotPublishing
        if ($openAiBotPublishing -eq $true) {
            Add-Finding -CheckId "AI-02" -Category "Copilot & AI" `
                -Title "OpenAI bot publishing ENABLED (Copilot Studio)" `
                -Status "Warn" -Impact "High" `
                -Details "Users can publish Copilot Studio bots that call OpenAI models. Business data may be exposed to external AI services." `
                -Recommendation "Disable if there is no explicit use case: intelligence.enableOpenAiBotPublishing = false." `
                -Reference "https://learn.microsoft.com/microsoft-copilot-studio/security-and-governance"
        } else {
            Add-Finding -CheckId "AI-02" -Category "Copilot & AI" `
                -Title "OpenAI bot publishing disabled (Copilot Studio)" `
                -Status "Pass" -Impact "High" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/microsoft-copilot-studio/security-and-governance"
        }

        $paAutomateCopilot = $tenantSettings.powerPlatform.powerAutomate.disableCopilot
        if ($paAutomateCopilot -eq $true) {
            Add-Finding -CheckId "AI-03" -Category "Copilot & AI" `
                -Title "Copilot in Power Automate disabled" `
                -Status "Pass" -Impact "Low" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-automate/copilot-overview"
        } else {
            Add-Finding -CheckId "AI-03" -Category "Copilot & AI" `
                -Title "Copilot in Power Automate enabled (default)" `
                -Status "Info" -Impact "Low" `
                -Details "Copilot assists in building flows. No direct security risk, but monitor usage in environments with sensitive data." `
                -Recommendation "Disable via powerAutomate.disableCopilot = true if AI-generated flows are a policy concern." `
                -Reference "https://learn.microsoft.com/power-automate/copilot-overview"
        }

        # 1.10 Billing policy creation by non-admins
        $billingByNonAdmin = $tenantSettings.powerPlatform.licensing.disableBillingPolicyCreationByNonAdminUsers
        if ($billingByNonAdmin -eq $true) {
            Add-Finding -CheckId "LIC-01" -Category "Licenses" `
                -Title "Billing policy creation restricted to admins" `
                -Status "Pass" -Impact "Medium" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/admin/pay-as-you-go-overview"
        } else {
            Add-Finding -CheckId "LIC-01" -Category "Licenses" `
                -Title "Non-admins can create billing policies" `
                -Status "Warn" -Impact "Medium" `
                -Details "Users without an admin role can create pay-as-you-go billing policies — risk of unexpected Azure charges." `
                -Recommendation '$s=Get-TenantSettings; $s.powerPlatform.licensing.disableBillingPolicyCreationByNonAdminUsers=$true; Set-TenantSettings -RequestBody $s' `
                -Reference "https://learn.microsoft.com/power-platform/admin/pay-as-you-go-overview"
        }

        # 1.11 Default Environment Routing
        $defaultRouting = $tenantSettings.powerPlatform.governance.enableDefaultEnvironmentRouting
        if ($defaultRouting -eq $true) {
            Add-Finding -CheckId "ENV-07" -Category "Environments" `
                -Title "Default Environment Routing enabled" `
                -Status "Pass" -Impact "Medium" `
                -Details "New makers are automatically routed to a personal developer environment — reduces clutter in the shared default environment." `
                -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/admin/default-environment-routing"
        } else {
            Add-Finding -CheckId "ENV-07" -Category "Environments" `
                -Title "Default Environment Routing NOT enabled" `
                -Status "Warn" -Impact "Medium" `
                -Details "New makers land in the shared default environment by default — leads to governance challenges and unmanaged content." `
                -Recommendation "Enable Default Environment Routing so new makers start in a personal developer environment." `
                -Reference "https://learn.microsoft.com/power-platform/admin/default-environment-routing"
        }

    } else {
        Add-Finding -CheckId "ENV-03" -Category "Tenant Settings" `
            -Title "Tenant settings could not be retrieved" `
            -Status "Warn" -Impact "High" `
            -Details "Check permissions: Power Platform Admin or Global Admin required." `
            -Recommendation "Verify the role of the account being used." -Reference ""
    }

    # 1.8 Environments without security group
    $envsWithoutSecGroup = $environments | Where-Object {
        -not $_.Internal.properties.securityGroupId -and $_.EnvironmentType -ne "Default"
    }
    $noSecGroupCount = @($envsWithoutSecGroup).Count
    if ($noSecGroupCount -eq 0) {
        Add-Finding -CheckId "ENV-06" -Category "Environments" `
            -Title "All non-default environments have a security group" `
            -Status "Pass" -Impact "High" `
            -Details "Every non-default environment is protected by an Entra ID Security Group. Access is restricted to explicitly assigned users — this aligns with Zero Trust least-privilege and prevents unauthorized tenant-wide access." `
            -Recommendation "Ensure that newly created environments are immediately assigned a security group before resources are deployed into them." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    } else {
        Add-Finding -CheckId "ENV-06" -Category "Environments" `
            -Title "$noSecGroupCount environment(s) without Entra ID Security Group" `
            -Status "Fail" -Impact "High" `
            -Details "Environments without a security group are accessible to all users in the tenant." `
            -Recommendation "Assign an Entra ID Security Group to each environment via the Power Platform Admin Center or Set-AdminPowerAppEnvironmentRoleAssignment." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    }

    # 1.9 Restricted guest access per environment (PPAC Security Score item)
    $envsWithoutGuestRestriction = $environments | Where-Object {
        $_.EnvironmentType -ne "Default" -and
        $_.Internal.properties.tenantSettings.restrictedGuestAccess -ne $true -and
        $_.Internal.properties.environmentFeatures.restrictedGuestAccess -ne $true
    }
    $guestUnrestrictedCount = @($envsWithoutGuestRestriction).Count
    if ($guestUnrestrictedCount -eq 0) {
        Add-Finding -CheckId "ENV-08" -Category "Environments" `
            -Title "Restricted guest access enabled in all non-default environments" `
            -Status "Pass" -Impact "Medium" `
            -Details "Guest users (B2B) have restricted access to Power Platform environments. This prevents external users from discovering and accessing resources they are not explicitly assigned to." `
            -Recommendation "Maintain this setting and periodically audit guest user assignments per environment." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    } else {
        Add-Finding -CheckId "ENV-08" -Category "Environments" `
            -Title "Restricted guest access not enforced in $guestUnrestrictedCount environment(s)" `
            -Status "Warn" -Impact "Medium" `
            -Details "Guest users may have broader access than intended. Without restriction, B2B guests can discover environments and access resources beyond their assigned scope." `
            -Recommendation "Enable restricted guest access per environment: Admin Center > Environments > Settings > Product > Features > Restrict guest access. Alternatively via PowerShell: Set-AdminPowerAppEnvironment." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    }

    return $environments
}

#endregion

#region ─── CHECK 2: DLP-BELEID ───────────────────────────────────────────────

function Test-DLPPolicies {
    param($Environments)
    Write-SectionHeader "DOMAIN 2 — Data Loss Prevention (DLP) Policies" "🛡️"

    $dlpPolicies = Get-SafeData { Get-DlpPolicy } -Default @()
    $policyCount = ($dlpPolicies | Measure-Object).Count

    Add-Finding -CheckId "DLP-01" -Category "DLP" `
        -Title "DLP policy inventory ($policyCount policies)" `
        -Status "Info" -Impact "Info" `
        -Details "Total number of DLP policies in the tenant." `
        -Recommendation "Document all DLP policies and assign ownership." `
        -Reference "https://learn.microsoft.com/power-platform/admin/powerapps-powershell"

    # 2.1 Is there a tenant-wide DLP policy?
    $tenantWidePolicies = $dlpPolicies | Where-Object {
        $_.Constraints.environmentFilter.filterType -eq "AllEnvironments" -or
        $_.environments.name -contains "*"
    }

    if (@($tenantWidePolicies).Count -gt 0) {
        Add-Finding -CheckId "DLP-02" -Category "DLP" `
            -Title "Tenant-wide DLP policy present" `
            -Status "Pass" -Impact "Critical" `
            -Details "$(@($tenantWidePolicies).Count) policy/policies applying to all environments." `
            -Recommendation "" `
            -Reference "https://www.cisa.gov/resources-tools/services/m365-power-platform"
    } else {
        Add-Finding -CheckId "DLP-02" -Category "DLP" `
            -Title "NO tenant-wide DLP policy found" `
            -Status "Fail" -Impact "Critical" `
            -Details "Without a tenant-wide DLP policy, users can freely combine connectors, including external and sensitive services." `
            -Recommendation "Create a tenant-wide DLP policy using New-DlpPolicy that covers all environments. Block risky connectors in the 'Blocked' group." `
            -Reference "https://www.cisa.gov/resources-tools/services/m365-power-platform"
    }

    # 2.2 Default environment DLP
    $defaultEnv = $Environments | Where-Object { $_.IsDefault -eq $true }
    if ($defaultEnv) {
        $defaultEnvId = $defaultEnv.EnvironmentName
        $defaultDLP = $dlpPolicies | Where-Object {
            $_.environments.name -contains $defaultEnvId -or
            $_.Constraints.environmentFilter.filterType -eq "AllEnvironments"
        }
        if (@($defaultDLP).Count -gt 0) {
            Add-Finding -CheckId "DLP-03" -Category "DLP" `
                -Title "Default environment has a DLP policy" `
                -Status "Pass" -Impact "Critical" `
                -Details "The default environment is protected by $(@($defaultDLP).Count) DLP policy/policies." `
                -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
        } else {
            Add-Finding -CheckId "DLP-03" -Category "DLP" `
                -Title "Default environment has NO DLP policy" `
                -Status "Fail" -Impact "Critical" `
                -Details "All tenant users have access to the default environment — without DLP they can freely combine all connectors." `
                -Recommendation "Immediately create a DLP policy for the default environment. All employees have access to it." `
                -Reference "https://www.cisa.gov/resources-tools/services/m365-power-platform"
        }
    }

    # 2.3 Block the HTTP connector (common source of unintended data leakage)
    $httpConnectorBlocked = $false
    foreach ($policy in $dlpPolicies) {
        $blocked = $policy.connectorGroups | Where-Object { $_.classification -eq "Blocked" }
        if ($blocked.connectors.id -contains "shared_webcontents" -or
            $blocked.connectors.name -like "*http*") {
            $httpConnectorBlocked = $true
            break
        }
    }
    if ($httpConnectorBlocked) {
        Add-Finding -CheckId "DLP-04" -Category "DLP" `
            -Title "HTTP/Web Contents connector blocked" `
            -Status "Pass" -Impact "High" -Details "" -Recommendation "" `
            -Reference "https://www.matthewdevaney.com/8-power-platform-dlp-policy-best-practices/"
    } else {
        Add-Finding -CheckId "DLP-04" -Category "DLP" `
            -Title "HTTP/Web Contents connector NOT blocked" `
            -Status "Warn" -Impact "High" `
            -Details "The HTTP connector allows arbitrary external API calls — high risk of data leakage and exfiltration." `
            -Recommendation "Add 'HTTP with Azure AD' and 'Web Contents' to the Blocked group in your DLP policy." `
            -Reference "https://www.matthewdevaney.com/8-power-platform-dlp-policy-best-practices/"
    }

    # 2.4 DLP Error Settings geconfigureerd?
    $dlpErrorSettings = Get-SafeData {
        Get-PowerAppDlpErrorSettings -TenantId (Get-TenantSettings).TenantId
    } -Default $null

    if ($dlpErrorSettings -and $dlpErrorSettings.ErrorMessageDetails.enabled) {
        Add-Finding -CheckId "DLP-05" -Category "DLP" `
            -Title "Custom DLP error message configured" `
            -Status "Pass" -Impact "Low" `
            -Details "Users see a governance message with contact information when a DLP violation occurs." `
            -Recommendation "" `
            -Reference "https://www.matthewdevaney.com/8-power-platform-dlp-policy-best-practices/"
    } else {
        Add-Finding -CheckId "DLP-05" -Category "DLP" `
            -Title "No custom DLP error message configured" `
            -Status "Warn" -Impact "Low" `
            -Details "Users receive a generic error message without explanation or contact information." `
            -Recommendation "Configure a governance URL and contact address via New-PowerAppDlpErrorSettings." `
            -Reference "https://www.matthewdevaney.com/8-power-platform-dlp-policy-best-practices/"
    }

    # 2.5 DLP default connector group = Blocked (Secure Default Environment guidance)
    $defaultGroupBlocked = $false
    foreach ($policy in $dlpPolicies) {
        $defaultGroup = $policy.defaultConnectorsClassification
        if (-not $defaultGroup) {
            # Try alternate property path
            $defaultGroup = $policy.connectorGroups |
                Where-Object { $_.classification -eq "General" } |
                Select-Object -ExpandProperty classification -First 1
        }
        if ($defaultGroup -eq "Blocked") {
            $defaultGroupBlocked = $true
            break
        }
    }
    if ($defaultGroupBlocked) {
        Add-Finding -CheckId "DLP-06" -Category "DLP" `
            -Title "New connectors are blocked by default in at least one DLP policy" `
            -Status "Pass" -Impact "High" `
            -Details "New connectors introduced by Microsoft are placed in the Blocked group by default, preventing unauthorized use until explicitly reviewed and reclassified by an admin." `
            -Recommendation "Ensure this setting is applied specifically to the default environment policy to enforce the strictest governance at the broadest access level." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
    } else {
        Add-Finding -CheckId "DLP-06" -Category "DLP" `
            -Title "New connectors are NOT blocked by default in any DLP policy" `
            -Status "Warn" -Impact "High" `
            -Details "When Microsoft releases new connectors, they are placed in the Non-Business group by default, making them immediately usable. This can introduce unreviewed data paths." `
            -Recommendation "Set the default connector classification to 'Blocked' on your tenant-wide and default environment DLP policies. Admin Center > Policies > Data policies > Edit policy > Connectors > Set default group to Blocked." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
    }

    return $dlpPolicies
}

#endregion

#region ─── CHECK 3: TENANT ISOLATION & CROSS-TENANT SECURITY ──────────────────────────────────────────

function Test-TenantIsolation {
    Write-SectionHeader "DOMAIN 3 — Tenant Isolation & Cross-Tenant Security" "🔒"

    # 3.1 Tenant Isolation enabled?
    $isolation = Get-SafeData { Get-PowerAppTenantIsolationPolicy -TenantId $Script:TenantId } -Default $null

    if ($isolation) {
        if ($isolation.properties.isDisabled -eq $false) {
            Add-Finding -CheckId "TEN-01" -Category "Tenant Isolation" `
                -Title "Tenant isolation is ENABLED" `
                -Status "Pass" -Impact "High" `
                -Details "Cross-tenant connector connections are blocked in accordance with the Zero Trust 'Assume Breach' principle." `
                -Recommendation "Carefully manage the allow-list via the Admin Center." `
                -Reference "https://learn.microsoft.com/power-platform/admin/cross-tenant-restrictions"
        } else {
            Add-Finding -CheckId "TEN-01" -Category "Tenant Isolation" `
                -Title "Tenant isolation is DISABLED" `
                -Status "Warn" -Impact "High" `
                -Details "Cross-tenant connections are allowed. Data can flow to/from external tenants via Entra ID connectors (SharePoint, Exchange, etc.)." `
                -Recommendation "Consider enabling tenant isolation via the Power Platform Admin Center. First run an impact analysis via the cross-tenant isolation report." `
                -Reference "https://learn.microsoft.com/power-platform/admin/cross-tenant-restrictions"
        }
    } else {
        Add-Finding -CheckId "TEN-01" -Category "Tenant Isolation" `
            -Title "Tenant isolation status could not be determined" `
            -Status "Info" -Impact "High" `
            -Details "Check manually in Power Platform Admin Center > Policies > Tenant Isolation." `
            -Recommendation "Enable tenant isolation if external collaboration is not required." `
            -Reference "https://learn.microsoft.com/power-platform/admin/cross-tenant-restrictions"
    }
}

#endregion

#region ─── CHECK 4: APPS & FLOWS INVENTARISATIE ──────────────────────────────

function Test-AppsAndFlows {
    Write-SectionHeader "DOMAIN 4 — Apps & Flows Inventory & Risk Signals" "⚡"

    # 4.1 Apps
    $allApps = Get-SafeData { Get-AdminPowerApp } -Default @()
    $appCount = @($allApps).Count

    Add-Finding -CheckId "APP-01" -Category "Apps" `
        -Title "Total canvas apps: $appCount" `
        -Status "Info" -Impact "Info" `
        -Details "Total number of Power Apps in the tenant." `
        -Recommendation "Configure the CoE Starter Kit for continuous inventory." `
        -Reference "https://learn.microsoft.com/power-platform/guidance/coe/overview"

    # 4.2 Apps shared with Everyone
    $sharedWithAll = $allApps | Where-Object {
        $_.Internal.properties.sharedWithTenantId -ne $null -or
        $_.Internal.properties.sharedWithEveryone -eq $true
    }
    if (@($sharedWithAll).Count -gt 0) {
        Add-Finding -CheckId "APP-02" -Category "Apps" `
            -Title "$(@($sharedWithAll).Count) app(s) shared with the entire tenant" `
            -Status "Warn" -Impact "High" `
            -Details "Apps shared with all users are accessible to guests and all employees." `
            -Recommendation "Verify whether broad sharing is necessary. Use security groups instead of 'Everyone'." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
    } else {
        Add-Finding -CheckId "APP-02" -Category "Apps" `
            -Title "No apps shared with the entire tenant" `
            -Status "Pass" -Impact "High" `
            -Details "No Power Apps are shared with the entire tenant ('Everyone'). App access is scoped to specific users or security groups, limiting the blast radius in case of a compromised app or data source." `
            -Recommendation "Continue to enforce targeted sharing via security groups. Periodically review app permissions using: Get-AdminPowerAppRoleAssignment." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/secure-default-environment"
    }

    # 4.3 Orphaned apps (no owner)
    $orphanedApps = $allApps | Where-Object {
        -not $_.Owner -or $_.Owner -eq "" -or $_.Owner -eq "Unknown"
    }
    if (@($orphanedApps).Count -gt 5) {
        Add-Finding -CheckId "APP-03" -Category "Apps" `
            -Title "$(@($orphanedApps).Count) potentially orphaned apps" `
            -Status "Warn" -Impact "Medium" `
            -Details "Apps without clear ownership are a governance and security risk." `
            -Recommendation "Use the CoE Starter Kit compliance process to identify owners and archive or delete apps." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/coe/core-components"
    } elseif (@($orphanedApps).Count -gt 0) {
        Add-Finding -CheckId "APP-03" -Category "Apps" `
            -Title "$(@($orphanedApps).Count) potentially orphaned apps" `
            -Status "Info" -Impact "Medium" `
            -Details "Small number of apps with missing ownership." `
            -Recommendation "Review and assign ownership via the CoE Starter Kit." -Reference ""
    } else {
        Add-Finding -CheckId "APP-03" -Category "Apps" `
            -Title "All apps have an owner" `
            -Status "Pass" -Impact "Medium" `
            -Details "Every Power App has an identified owner. This ensures accountability, enables timely maintenance, and prevents apps from becoming unmanaged shadow IT." `
            -Recommendation "Periodically re-validate ownership during offboarding processes. Use the CoE Starter Kit to automate ownership reviews: Get-AdminPowerApp | Where-Object { -not `$_.Owner }." `
            -Reference "https://learn.microsoft.com/power-platform/guidance/coe/core-components"
    }

    # 4.4 Cloud Flows
    $allFlows = Get-SafeData { Get-AdminFlow } -Default @()
    $flowCount = @($allFlows).Count
    $enabledFlows = $allFlows | Where-Object { $_.Internal.properties.state -eq "Started" }

    Add-Finding -CheckId "FLW-01" -Category "Flows" `
        -Title "Total cloud flows: $flowCount (active: $(@($enabledFlows).Count))" `
        -Status "Info" -Impact "Info" `
        -Details "Inventory of all Power Automate cloud flows in the tenant." `
        -Recommendation "Perform regular flow audits. Remove inactive/unused flows." `
        -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"

    # 4.5 Flows with HTTP/external triggers
    $flowsWithHTTP = $allFlows | Where-Object {
        $_.Internal.properties.definition.triggers -match "http" -or
        $_.Internal.properties.connectionReferences -match "webcontents"
    }
    if (@($flowsWithHTTP).Count -gt 0) {
        Add-Finding -CheckId "FLW-02" -Category "Flows" `
            -Title "$(@($flowsWithHTTP).Count) flow(s) with potential HTTP/external connector" `
            -Status "Warn" -Impact "High" `
            -Details "Flows with HTTP triggers or external connectors can exfiltrate data outside the tenant." `
            -Recommendation "Review these flows and ensure they comply with DLP policies. Consider blocking HTTP connectors." `
            -Reference "https://www.matthewdevaney.com/8-power-platform-dlp-policy-best-practices/"
    }

    # 4.6 Desktop Flows
    $desktopFlows = Get-SafeData { Get-AdminFlowRunDetail } -Default @()
    Add-Finding -CheckId "FLW-03" -Category "Flows" `
        -Title "Desktop Flows (RPA) check" `
        -Status "Info" -Impact "Info" `
        -Details "Desktop flows require machine credentials — ensure least-privilege service accounts are used." `
        -Recommendation "Use dedicated service accounts with MFA for desktop flow execution. Restrict machine permissions." `
        -Reference "https://learn.microsoft.com/power-platform/well-architected/security/principles"
}

#endregion

#region ─── CHECK 5: CUSTOM CONNECTORS ────────────────────────────────────────

function Test-CustomConnectors {
    Write-SectionHeader "DOMAIN 5 — Custom Connectors" "🔌"

    $customConnectors = Get-SafeData { Get-AdminPowerAppConnector -FilterNonCustomConnectors } -Default @()
    $count = @($customConnectors).Count

    if ($count -eq 0) {
        Add-Finding -CheckId "CON-01" -Category "Connectors" `
            -Title "No custom connectors found" `
            -Status "Pass" -Impact "Medium" `
            -Details "No custom connectors are present in the tenant. Custom connectors can introduce unvetted external endpoints and bypass DLP policies, so their absence reduces the attack surface." `
            -Recommendation "If custom connectors are introduced in the future, enforce a review process and include them explicitly in DLP policies." `
            -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"
        return
    }

    Add-Finding -CheckId "CON-01" -Category "Connectors" `
        -Title "$count custom connector(s) found" `
        -Status "Warn" -Impact "Medium" `
        -Details "Custom connectors fall outside standard DLP classifications and require explicit classification." `
        -Recommendation "Classify all custom connectors as Business, Non-Business, or Blocked in every relevant DLP policy. Verify API keys and authentication methods." `
        -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"

    # Check if custom connectors use OAuth
    $noOAuthConnectors = $customConnectors | Where-Object {
        $_.Internal.properties.connectionParameters -notmatch "oauthSetting"
    }
    if (@($noOAuthConnectors).Count -gt 0) {
        Add-Finding -CheckId "CON-02" -Category "Connectors" `
            -Title "$(@($noOAuthConnectors).Count) custom connector(s) without OAuth" `
            -Status "Warn" -Impact "High" `
            -Details "Custom connectors using API Key or Basic Auth are more susceptible to credential leakage than OAuth." `
            -Recommendation "Migrate to OAuth 2.0 authentication for custom connectors. Store secrets in Azure Key Vault." `
            -Reference "https://learn.microsoft.com/power-platform/well-architected/security/principles"
    } else {
        Add-Finding -CheckId "CON-02" -Category "Connectors" `
            -Title "All custom connectors use OAuth" `
            -Status "Pass" -Impact "High" -Details "" -Recommendation "" -Reference ""
    }
}

#endregion

#region ─── CHECK 6: BEHEERDERS & ROLLEN ──────────────────────────────────────

function Test-AdminRoles {
    Write-SectionHeader "DOMAIN 6 — Administrators, Roles & Least Privilege" "👤"

    # 6.1 Power Platform admins
    $adminRoles = Get-SafeData {
        Get-AdminPowerAppEnvironmentRoleAssignment -EnvironmentName "~Default~"
    } -Default @()

    Add-Finding -CheckId "ADM-01" -Category "Roles" `
        -Title "Review Power Platform administrator roles" `
        -Status "Info" -Impact "High" `
        -Details "Manually verify the number of Global Admins vs Power Platform Admins. Use delegated roles where possible." `
        -Recommendation "Use the Power Platform Administrator or Dynamics 365 Administrator role instead of Global Administrator for PP management. Apply Just-In-Time access." `
        -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"

    # 6.2 Environment maker roles
    $envAdmins = Get-SafeData {
        Get-AdminPowerAppEnvironment | ForEach-Object {
            Get-AdminPowerAppEnvironmentRoleAssignment -EnvironmentName $_.EnvironmentName
        }
    } -Default @()

    $systemAdminCount = @($envAdmins | Where-Object { $_.RoleName -eq "SystemAdministrator" }).Count
    if ($systemAdminCount -gt 20) {
        Add-Finding -CheckId "ADM-02" -Category "Roles" `
            -Title "$systemAdminCount System Administrator role assignments" `
            -Status "Warn" -Impact "High" `
            -Details "A large number of System Administrators increases the attack surface and makes privilege escalation easier." `
            -Recommendation "Apply the Least Privilege principle. Use System Customizer instead of System Administrator where full control is not required." `
            -Reference "https://learn.microsoft.com/power-platform/well-architected/security/principles"
    } elseif ($systemAdminCount -gt 0) {
        Add-Finding -CheckId "ADM-02" -Category "Roles" `
            -Title "$systemAdminCount System Administrator role assignments (acceptable)" `
            -Status "Pass" -Impact "High" -Details "" -Recommendation "" -Reference ""
    }

    # 6.3 Service Accounts check
    Add-Finding -CheckId "ADM-03" -Category "Roles" `
        -Title "Service accounts and non-interactive accounts" `
        -Status "Info" -Impact "Medium" `
        -Details "Ensure service accounts do not have Global Admin rights. Use non-interactive accounts with MFA bypass only when strictly necessary." `
        -Recommendation "Implement Conditional Access policies for service accounts. Use Managed Identities or Workload Identities where possible." `
        -Reference "https://github.com/microsoft/coe-starter-kit/releases"
}

#endregion

#region ─── CHECK 7: AUDIT & MONITORING ───────────────────────────────────────

function Test-AuditAndMonitoring {
    Write-SectionHeader "DOMAIN 7 — Audit, Logging & Monitoring" "📊"

    # 7.1 Activity logging
    Add-Finding -CheckId "AUD-01" -Category "Audit" `
        -Title "Power Apps activity logging (Microsoft Purview)" `
        -Status "Info" -Impact "High" `
        -Details "Power Apps integrates with Microsoft Purview (Office Security & Compliance) for activity logging." `
        -Recommendation "Verify that 'Audit logging' is enabled in the Microsoft Purview Compliance Center. Connect to a SIEM (Sentinel) for real-time detection." `
        -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"

    # 7.2 Tenant-level analytics
    $tenantAnalytics = Get-SafeData {
        $settings = Get-TenantSettings
        $settings.powerPlatform.governance.enableTenantLevelAnalytics
    } -Default $null

    if ($tenantAnalytics -eq $true) {
        Add-Finding -CheckId "AUD-02" -Category "Audit" `
            -Title "Tenant-wide analytics enabled" `
            -Status "Pass" -Impact "Medium" `
            -Details "Tenant-wide analytics are required for the Security Score in the Admin Center." `
            -Recommendation "" `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    } else {
        Add-Finding -CheckId "AUD-02" -Category "Audit" `
            -Title "Tenant-wide analytics NOT enabled or unknown" `
            -Status "Warn" -Impact "Medium" `
            -Details "Without tenant-wide analytics the Security Score in the Admin Center is not available." `
            -Recommendation "Enable tenant-wide analytics via Power Platform Admin Center > Settings > Tenant Settings > Analytics." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    }

    # 7.3 CoE Starter Kit recommendation
    Add-Finding -CheckId "AUD-03" -Category "Audit" `
        -Title "CoE Starter Kit for continuous monitoring" `
        -Status "Info" -Impact "Medium" `
        -Details "The CoE Starter Kit provides dashboards, anomaly detection, and compliance workflows on top of baseline monitoring." `
        -Recommendation "Install the CoE Starter Kit for production monitoring. Configure the sync flows and Power BI dashboards." `
        -Reference "https://learn.microsoft.com/power-platform/guidance/coe/overview"

    # 7.4 Microsoft Sentinel integration
    Add-Finding -CheckId "AUD-04" -Category "Audit" `
        -Title "SIEM integration (Microsoft Sentinel)" `
        -Status "Info" -Impact "High" `
        -Details "Power Platform audit events can be forwarded to Sentinel via the Office 365 Management API for advanced threat detection." `
        -Recommendation "Configure the 'Microsoft Power Platform' data connector in Microsoft Sentinel. Create analytics rules for anomalous behavior (many new flows, bulk app sharing)." `
        -Reference "https://learn.microsoft.com/power-platform/admin/governance-considerations"
}

#endregion

#region ─── CHECK 8: MANAGED ENVIRONMENTS ────────────────────────────────────

function Test-ManagedEnvironments {
    param($Environments)
    Write-SectionHeader "DOMAIN 8 — Managed Environments & IP Security" "🛡️"

    $managedEnvs = $Environments | Where-Object {
        $_.Internal.properties.governanceConfiguration.protectionLevel -eq "Standard"
    }
    $managedCount = @($managedEnvs).Count
    $totalNonDefault = @($Environments | Where-Object { $_.IsDefault -eq $false }).Count

    if ($managedCount -eq $totalNonDefault -and $totalNonDefault -gt 0) {
        Add-Finding -CheckId "MGD-01" -Category "Managed Environments" `
            -Title "All production environments are Managed Environments" `
            -Status "Pass" -Impact "High" `
            -Details "$managedCount/$totalNonDefault environments are configured as Managed Environment." `
            -Recommendation "" `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    } elseif ($managedCount -gt 0) {
        Add-Finding -CheckId "MGD-01" -Category "Managed Environments" `
            -Title "Partial Managed Environments: $managedCount/$totalNonDefault" `
            -Status "Warn" -Impact "High" `
            -Details "Unmanaged environments lack advanced security features: IP Firewall, sharing controls, maker welcome." `
            -Recommendation "Convert all production environments to Managed Environments to access advanced security controls." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    } else {
        Add-Finding -CheckId "MGD-01" -Category "Managed Environments" `
            -Title "No Managed Environments configured" `
            -Status "Fail" -Impact "High" `
            -Details "Without Managed Environments, IP Firewall, extended DLP, sharing limits, and security score are not available." `
            -Recommendation "Convert environments to Managed Environments in the Power Platform Admin Center. Requires Power Platform Premium or Dynamics 365 license." `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    }

    # IP Firewall check
    Add-Finding -CheckId "MGD-02" -Category "Managed Environments" `
        -Title "IP Firewall configuration" `
        -Status "Info" -Impact "High" `
        -Details "IP Firewall restricts Power Platform access to trusted IP ranges (e.g. corporate network, VPN)." `
        -Recommendation "Configure IP Firewall for Managed Environments with known IP ranges from your organization. Also enable IP cookie binding for session security." `
        -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/assess-security-posture"

    # Customer Lockbox (PPAC Security Score item / Microsoft Security Checklist)
    $lockboxEnabled = Get-SafeData {
        $ts = Get-TenantSettings
        $ts.powerPlatform.governance.enableCustomerLockbox
    } -Default $null
    if ($lockboxEnabled -eq $true) {
        Add-Finding -CheckId "MGD-03" -Category "Managed Environments" `
            -Title "Customer Lockbox for Power Platform is ENABLED" `
            -Status "Pass" -Impact "Medium" `
            -Details "Microsoft support engineers require explicit admin approval before accessing customer data in Dataverse. Aligns with Zero Trust 'Assume Breach' and data sovereignty requirements." `
            -Recommendation "Maintain this setting and configure a review process for Lockbox requests. Requests are tracked in the Microsoft 365 compliance center." `
            -Reference "https://learn.microsoft.com/power-platform/admin/about-lockbox"
    } elseif ($lockboxEnabled -eq $false) {
        Add-Finding -CheckId "MGD-03" -Category "Managed Environments" `
            -Title "Customer Lockbox for Power Platform is DISABLED" `
            -Status "Warn" -Impact "Medium" `
            -Details "Without Customer Lockbox, Microsoft support engineers can access Dataverse data without explicit admin approval. Required for high-compliance environments (GDPR, HIPAA, FedRAMP)." `
            -Recommendation "Enable Customer Lockbox via Microsoft 365 admin center > Settings > Org settings > Customer Lockbox. Requires M365 E5/A5/G5 or Power Platform add-on license." `
            -Reference "https://learn.microsoft.com/power-platform/admin/about-lockbox"
    } else {
        Add-Finding -CheckId "MGD-03" -Category "Managed Environments" `
            -Title "Customer Lockbox status could not be determined" `
            -Status "Info" -Impact "Medium" `
            -Details "Customer Lockbox requires explicit approval for Microsoft support access to Dataverse data. Status could not be retrieved automatically." `
            -Recommendation "Check manually: Microsoft 365 admin center > Settings > Org settings > Customer Lockbox. Requires M365 E5/A5/G5 or Power Platform add-on." `
            -Reference "https://learn.microsoft.com/power-platform/admin/about-lockbox"
    }

    # Per managed environment: detailed security settings
    if ($managedCount -gt 0) {
        $solutionCheckerFail    = 0
        $sharingUnlimited       = 0
        $ipFirewallUnconfigured = 0
        $cookieBindingDisabled  = 0
        $vnetUnconfigured       = 0

        foreach ($env in @($managedEnvs)) {
            $extSettings = $null
            try { $extSettings = $env.Internal.properties.governanceConfiguration.settings.extendedSettings } catch {}

            # Solution Checker enforcement
            $solutionMode = if ($extSettings) { $extSettings.solutionCheckerMode } else { $null }
            if ($solutionMode -notin @("Warn", "Block")) { $solutionCheckerFail++ }

            # Sharing limits (-1 or empty = unlimited)
            $maxShare = if ($extSettings) { $extSettings.maxLimitUserSharing } else { $null }
            if (-not $maxShare -or $maxShare -eq -1) { $sharingUnlimited++ }

            # IP Firewall allowlist
            $ipRanges = if ($extSettings) { $extSettings.ipFirewallAllowedIpRanges } else { $null }
            if (-not $ipRanges -or @($ipRanges).Count -eq 0) { $ipFirewallUnconfigured++ }

            # IP address-based cookie binding (prevents token/session replay attacks)
            $cookieBinding = if ($extSettings) { $extSettings.enableIPCookieBinding } else { $null }
            if ($cookieBinding -ne $true) { $cookieBindingDisabled++ }

            # Azure Virtual Network policy
            $vnetId = $null
            try { $vnetId = $env.Internal.properties.linkedEnvironmentMetadata.resourceId } catch {}
            if (-not $vnetId) {
                $vnetId = Get-SafeData {
                    $env.Internal.properties.enterprisePolicies |
                        Where-Object { $_.type -like "*virtualNetwork*" } |
                        Select-Object -First 1 -ExpandProperty id
                } -Default $null
            }
            if (-not $vnetId) { $vnetUnconfigured++ }
        }

        # MGD-04 Solution Checker
        if ($solutionCheckerFail -eq 0) {
            Add-Finding -CheckId "MGD-04" -Category "Managed Environments" `
                -Title "Solution Checker configured in all managed environments" `
                -Status "Pass" -Impact "Medium" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/alm/solution-checker-enforce"
        } else {
            Add-Finding -CheckId "MGD-04" -Category "Managed Environments" `
                -Title "Solution Checker not configured in $solutionCheckerFail/$managedCount managed environment(s)" `
                -Status $(if ($solutionCheckerFail -eq $managedCount) { "Fail" } else { "Warn" }) -Impact "Medium" `
                -Details "Environments without solution checker lack automatic quality and security validation during solution imports." `
                -Recommendation "Set Solution Checker to 'Warn' or 'Block' via Admin Center > Managed Environments > Enhanced governance." `
                -Reference "https://learn.microsoft.com/power-platform/alm/solution-checker-enforce"
        }

        # MGD-05 Sharing limits
        if ($sharingUnlimited -eq 0) {
            Add-Finding -CheckId "MGD-05" -Category "Managed Environments" `
                -Title "Sharing limits configured in all managed environments" `
                -Status "Pass" -Impact "Medium" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/admin/managed-environment-sharing-limits"
        } else {
            Add-Finding -CheckId "MGD-05" -Category "Managed Environments" `
                -Title "No sharing limits in $sharingUnlimited/$managedCount managed environment(s)" `
                -Status "Warn" -Impact "Medium" `
                -Details "Without sharing limits, apps can be shared with an unlimited number of individuals, bypassing governance." `
                -Recommendation "Configure sharing limits via Admin Center > Managed Environments (recommended: max 20 individuals or use security groups)." `
                -Reference "https://learn.microsoft.com/power-platform/admin/managed-environment-sharing-limits"
        }

        # MGD-06 IP Firewall
        if ($ipFirewallUnconfigured -eq 0) {
            Add-Finding -CheckId "MGD-06" -Category "Managed Environments" `
                -Title "IP Firewall allowlist configured in all managed environments" `
                -Status "Pass" -Impact "High" -Details "" -Recommendation "" `
                -Reference "https://learn.microsoft.com/power-platform/admin/ip-firewall"
        } else {
            Add-Finding -CheckId "MGD-06" -Category "Managed Environments" `
                -Title "IP Firewall allowlist missing in $ipFirewallUnconfigured/$managedCount managed environment(s)" `
                -Status "Warn" -Impact "High" `
                -Details "Without IP Firewall, Power Platform is accessible from any IP address, including unmanaged devices outside the corporate network." `
                -Recommendation "Configure an IP allowlist per managed environment with corporate network and VPN ranges. Also enable IP cookie binding for additional session security." `
                -Reference "https://learn.microsoft.com/power-platform/admin/ip-firewall"
        }

        # MGD-07 IP address-based cookie binding (PPAC Security Score item)
        if ($cookieBindingDisabled -eq 0) {
            Add-Finding -CheckId "MGD-07" -Category "Managed Environments" `
                -Title "IP address-based cookie binding enabled in all managed environments" `
                -Status "Pass" -Impact "High" `
                -Details "IP cookie binding binds session cookies to the originating IP address, preventing session/token replay attacks from a different IP." `
                -Recommendation "Maintain this setting. Review allowed IP ranges periodically alongside the IP Firewall configuration." `
                -Reference "https://learn.microsoft.com/power-platform/admin/block-cookie-replay-attack"
        } else {
            Add-Finding -CheckId "MGD-07" -Category "Managed Environments" `
                -Title "IP address-based cookie binding disabled in $cookieBindingDisabled/$managedCount managed environment(s)" `
                -Status "Warn" -Impact "High" `
                -Details "Without IP cookie binding, a stolen session token can be replayed from a different IP address, bypassing IP Firewall protections." `
                -Recommendation "Enable IP address-based cookie binding per environment via Admin Center > Managed Environments > Security settings, or via the Dataverse OData API: enableIPCookieBinding = true." `
                -Reference "https://learn.microsoft.com/power-platform/admin/block-cookie-replay-attack"
        }

        # MGD-08 Azure Virtual Network (PPAC Security Score item)
        if ($vnetUnconfigured -eq 0) {
            Add-Finding -CheckId "MGD-08" -Category "Managed Environments" `
                -Title "Azure Virtual Network policy configured in all managed environments" `
                -Status "Pass" -Impact "High" `
                -Details "All managed environments are connected to an Azure VNet, ensuring traffic stays within the private network and preventing public internet exposure." `
                -Recommendation "Maintain VNet policies and review subnet allocations regularly." `
                -Reference "https://learn.microsoft.com/power-platform/admin/vnet-support-overview"
        } else {
            Add-Finding -CheckId "MGD-08" -Category "Managed Environments" `
                -Title "No Azure Virtual Network policy in $vnetUnconfigured/$managedCount managed environment(s)" `
                -Status "Info" -Impact "High" `
                -Details "Environments without a VNet policy rely solely on IP Firewall for network perimeter control. VNet integration provides private connectivity, service endpoint enforcement, and network-level isolation." `
                -Recommendation "Evaluate Azure VNet integration (requires Azure subscription and VNet delegation). Configure via Admin Center > Environments > Settings > Enterprise policies. See: learn.microsoft.com/power-platform/admin/vnet-support-overview" `
                -Reference "https://learn.microsoft.com/power-platform/admin/vnet-support-overview"
        }
    }
}

#endregion

#region ─── CHECK 9: DATAVERSE BEVEILIGING & AUDITING ────────────────────────

function Test-DataverseAuditing {
    param($Environments)
    Write-SectionHeader "DOMAIN 9 — Dataverse Security & Auditing" "🗄️"

    $dataverseEnvs = @($Environments | Where-Object {
        $_.Internal.properties.linkedEnvironmentMetadata.instanceApiUrl
    })

    if ($dataverseEnvs.Count -eq 0) {
        Add-Finding -CheckId "DVS-01" -Category "Dataverse" `
            -Title "No Dataverse environments found" `
            -Status "Info" -Impact "Info" `
            -Details "No environments with a Dataverse database detected." `
            -Recommendation "" -Reference ""
        return
    }

    Add-Finding -CheckId "DVS-01" -Category "Dataverse" `
        -Title "Dataverse environments found: $($dataverseEnvs.Count)" `
        -Status "Info" -Impact "Info" `
        -Details "Environments with Dataverse require additional security settings: auditing, column security, and hierarchy security." `
        -Recommendation "Review each Dataverse environment for: (1) auditing enabled at org and table level, (2) column-level security profiles for sensitive fields, (3) team and role-based access using least privilege. Use the Power Platform Admin Center or the Dataverse Web API to validate these settings." `
        -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"

    # Attempt to retrieve audit settings via the Dataverse Web API
    # Requires a token for the Dataverse resource (org-specific audience)
    $sessionVar = Get-Variable -Name 'currentSession' -Scope Global -ErrorAction SilentlyContinue
    $auditChecked = $false

    foreach ($env in $dataverseEnvs) {
        $instanceUrl = $env.Internal.properties.linkedEnvironmentMetadata.instanceApiUrl
        $envName     = $env.DisplayName
        if (-not $instanceUrl) { continue }
        if (-not $instanceUrl.EndsWith('/')) { $instanceUrl += '/' }

        $orgData = $null
        if ($sessionVar -and $sessionVar.Value.bearerToken) {
            $orgData = Get-SafeData {
                $reqHeaders = @{
                    Authorization    = "Bearer $($sessionVar.Value.bearerToken)"
                    Accept           = "application/json"
                    "OData-MaxVersion" = "4.0"
                    "OData-Version"    = "4.0"
                }
                $orgUri = "${instanceUrl}api/data/v9.2/organizations?`$select=isauditenabled,isuseraccessauditenabled,isreadauditenabled"
                (Invoke-RestMethod -Uri $orgUri -Headers $reqHeaders -ErrorAction Stop).value | Select-Object -First 1
            } -Default $null
        }

        if ($orgData) {
            $auditChecked = $true
            if ($orgData.isauditenabled -eq $true) {
                Add-Finding -CheckId "DVS-02" -Category "Dataverse" `
                    -Title "[$envName] Dataverse auditing enabled" `
                    -Status "Pass" -Impact "High" -Details "" -Recommendation "" `
                    -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"
            } else {
                Add-Finding -CheckId "DVS-02" -Category "Dataverse" `
                    -Title "[$envName] Dataverse auditing DISABLED" `
                    -Status "Fail" -Impact "High" `
                    -Details "Audit logging is disabled — changes to data and access events are not tracked." `
                    -Recommendation "Enable via: Admin Center > $envName > Settings > Auditing and logs > Audit settings > Start auditing." `
                    -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"
            }

            if ($orgData.isuseraccessauditenabled -eq $true) {
                Add-Finding -CheckId "DVS-03" -Category "Dataverse" `
                    -Title "[$envName] User access audit enabled" `
                    -Status "Pass" -Impact "Medium" -Details "" -Recommendation "" `
                    -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"
            } else {
                Add-Finding -CheckId "DVS-03" -Category "Dataverse" `
                    -Title "[$envName] User access audit DISABLED" `
                    -Status "Warn" -Impact "Medium" `
                    -Details "Login and access events are not logged for this Dataverse environment." `
                    -Recommendation "Enable via: Admin Center > $envName > Settings > Auditing > Log user access." `
                    -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"
            }
        }
    }

    if (-not $auditChecked) {
        Add-Finding -CheckId "DVS-02" -Category "Dataverse" `
            -Title "Dataverse audit status requires manual verification" `
            -Status "Info" -Impact "High" `
            -Details "The Dataverse Web API is not reachable via the current session token (requires an org-specific token). Check manually per environment." `
            -Recommendation "Admin Center > [Environment] > Settings > Auditing and logs > Audit settings. Enable 'Start auditing', 'Log user access', and 'Read logs' for all production environments." `
            -Reference "https://learn.microsoft.com/power-apps/developer/data-platform/auditing/overview"
    }

    # Column Level Security guidance
    Add-Finding -CheckId "DVS-04" -Category "Dataverse" `
        -Title "Dataverse Column Level Security: manual review required" `
        -Status "Info" -Impact "Medium" `
        -Details "Column Level Security (CLS) restricts access to sensitive fields in Dataverse tables — this cannot be validated automatically." `
        -Recommendation "Review CLS profiles for tables with sensitive data: Dataverse > Settings > Security > Field security profiles." `
        -Reference "https://learn.microsoft.com/power-platform/admin/field-level-security"
}

#endregion

#region ─── CHECK 10: CONDITIONAL ACCESS & IDENTITY ──────────────────────────

function Test-ConditionalAccess {
    Write-SectionHeader "DOMAIN 10 — Conditional Access & Identity Security" "🔑"

    # CAP-01: Power Platform and Dataverse in CA policy
    Add-Finding -CheckId "CAP-01" -Category "Conditional Access" `
        -Title "Conditional Access for Power Platform: manual verification required" `
        -Status "Info" -Impact "Critical" `
        -Details "Power Platform (appId: 475226c6-020e-4fb2-8a90-7a972cbfc1d4) and Dataverse/Dynamics (appId: 00000007-0000-0000-c000-000000000000) must be included in CA policy with MFA + compliant device." `
        -Recommendation "Verify in Entra ID > Security > Conditional Access that MFA and device compliance apply to both app registrations." `
        -Reference "https://learn.microsoft.com/power-platform/guidance/adoption/conditional-access"

    # CAP-02: Break-glass accounts
    Add-Finding -CheckId "CAP-02" -Category "Conditional Access" `
        -Title "Break-glass accounts: verify CA exclusion and monitoring" `
        -Status "Info" -Impact "High" `
        -Details "Emergency access (break-glass) accounts are typically excluded from CA policies. Ensure this is monitored via Entra Sign-in logs and a Sentinel alert." `
        -Recommendation "Verify: Entra ID > Security > Conditional Access + alerts for break-glass sign-ins (named locations + monitoring)." `
        -Reference "https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access"

    # CAP-03: Continuous Access Evaluation
    Add-Finding -CheckId "CAP-03" -Category "Conditional Access" `
        -Title "Continuous Access Evaluation (CAE) for Power Platform" `
        -Status "Info" -Impact "Medium" `
        -Details "CAE ensures Entra ID tokens are immediately revoked on risk events, including active Power Platform sessions." `
        -Recommendation "Verify that CAE is enabled in Entra ID and confirm that Power Platform sessions support near-real-time revocation." `
        -Reference "https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation"

    # CAP-04: Session timeout (per-environment setting in Dataverse)
    Add-Finding -CheckId "CAP-04" -Category "Conditional Access" `
        -Title "Model-driven app session timeout: check per environment" `
        -Status "Info" -Impact "Medium" `
        -Details "Session timeout for model-driven apps (Dataverse) is a per-environment setting and cannot be read centrally via the module." `
        -Recommendation "Check and configure via: Admin Center > [Environment] > Settings > Users + Permissions > Session management (recommended: 60-480 min idle timeout)." `
        -Reference "https://learn.microsoft.com/power-platform/admin/user-session-management"
}

#endregion

#region ─── CHECK 11: PPAC SECURITY SCORE ────────────────────────────────────

function Test-PPACSecurityScore {
    Write-SectionHeader "DOMAIN 11 — Power Platform Admin Center Security Score" "🎯"

    # Script's own score always available
    $totalNonInfo = $Script:Score.Total - $Script:Score.Info
    $scriptPct    = if ($totalNonInfo -gt 0) { [math]::Round(($Script:Score.Pass / $totalNonInfo) * 100, 1) } else { 0 }
    Add-Finding -CheckId "SCS-01" -Category "Security Score" `
        -Title "Script Security Score: $scriptPct% ($($Script:Score.Pass)/$totalNonInfo checks passed)" `
        -Status "Info" -Impact "Info" `
        -Details "Internally calculated based on all measurable checks: $($Script:Score.Pass) Pass | $($Script:Score.Fail) Fail | $($Script:Score.Warn) Warn | $($Script:Score.Info) Info." `
        -Recommendation "" -Reference ""

    # Retrieve bearer token and tenant ID from the PowerApps admin module session
    $bearerToken = $null
    $tenantId    = $null
    foreach ($varName in @('currentSession', 'CurrentSession')) {
        $sessionVar = Get-Variable -Name $varName -Scope Global -ErrorAction SilentlyContinue
        if ($sessionVar -and $sessionVar.Value.bearerToken) {
            $bearerToken = $sessionVar.Value.bearerToken
            $tenantId    = $sessionVar.Value.tenantId
            break
        }
    }

    # Fallback: derive tenant ID from environment metadata
    if (-not $tenantId) {
        $tenantId = Get-SafeData {
            (Get-AdminPowerAppEnvironment | Select-Object -First 1).Internal.properties.tenantId
        } -Default $null
    }

    # Store tenant ID at script scope for use in reports
    if ($tenantId) { $Script:TenantId = $tenantId }

    if (-not $tenantId) {
        Add-Finding -CheckId "SCS-02" -Category "Security Score" `
            -Title "PPAC Security Score could not be retrieved (tenant ID unknown)" `
            -Status "Info" -Impact "Info" `
            -Details "Check the official PPAC Security Score manually in the Power Platform Admin Center." `
            -Recommendation "Navigate to: https://admin.powerplatform.microsoft.com/security" `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
        return
    }

    $reqHeaders = @{ Accept = 'application/json' }
    if ($bearerToken) { $reqHeaders['Authorization'] = "Bearer $bearerToken" }

    # Try multiple known API endpoints for the PPAC security score
    $scoreData = $null
    foreach ($endpoint in @(
        "https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/tenants/$tenantId/securityViewInfo?api-version=2024-05-01",
        "https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/scopes/admin/securitySummary?api-version=2022-03-01"
    )) {
        $scoreData = Get-SafeData {
            Invoke-RestMethod -Method GET -Uri $endpoint -Headers $reqHeaders -ErrorAction Stop
        } -Default $null
        if ($scoreData) { break }
    }

    if ($scoreData) {
        $ppacScore = if ($null -ne $scoreData.score)         { $scoreData.score }
                     elseif ($null -ne $scoreData.securityScore)  { $scoreData.securityScore }
                     elseif ($null -ne $scoreData.overallScore)   { $scoreData.overallScore }
                     else { $null }
        $ppacMax   = if ($null -ne $scoreData.maxScore)      { $scoreData.maxScore }
                     elseif ($null -ne $scoreData.totalScore)     { $scoreData.totalScore }
                     else { 100 }

        if ($null -ne $ppacScore) {
            $ppacPct = if ($ppacMax -gt 0) { [math]::Round(($ppacScore / $ppacMax) * 100, 1) } else { 0 }
            Add-Finding -CheckId "SCS-02" -Category "Security Score" `
                -Title "PPAC Security Score: $ppacScore/$ppacMax ($ppacPct%)" `
                -Status "Info" -Impact "Info" `
                -Details "Official Microsoft security score for your tenant, retrieved from the Power Platform Admin Center." `
                -Recommendation "Improve the score by implementing the recommended security controls in Admin Center > Security." `
                -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
        }

        # Individual security controls as separate findings
        $controls = if ($scoreData.controls)         { $scoreData.controls }
                    elseif ($scoreData.securityControls) { $scoreData.securityControls }
                    elseif ($scoreData.value)             { $scoreData.value }
                    else { $null }

        if ($controls) {
            $ctrlIdx = 10
            foreach ($control in $controls) {
                $ctrlIdx++
                $ctrlName   = if ($control.displayName)     { $control.displayName }
                              elseif ($control.title)        { $control.title }
                              else                           { $control.name }
                $ctrlStatus = if ($control.status)          { $control.status }
                              elseif ($control.complianceState) { $control.complianceState }
                              else                           { "Unknown" }
                $ctrlDesc   = if ($control.description)     { $control.description }
                              elseif ($control.recommendation){ $control.recommendation }
                              else                           { "" }
                $ctrlPoints = if ($null -ne $control.score -and $null -ne $control.maxScore) {
                                  "$($control.score)/$($control.maxScore) pt"
                              } elseif ($null -ne $control.achievedScore) {
                                  "$($control.achievedScore) pt"
                              } else { "" }

                $ctrlFindingStatus = switch -Wildcard ($ctrlStatus) {
                    "Compliant*"    { "Pass" }
                    "NonCompliant*" { "Fail" }
                    "NotApplicable" { "Info" }
                    default         { "Warn" }
                }

                if ($ctrlName) {
                    Add-Finding -CheckId "SCS-$ctrlIdx" -Category "Security Score - Control" `
                        -Title "[PPAC] $ctrlName$(if ($ctrlPoints) { " ($ctrlPoints)" })" `
                        -Status $ctrlFindingStatus -Impact "Medium" `
                        -Details $ctrlDesc `
                        -Recommendation "See the Power Platform Admin Center > Security for direct action." `
                        -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
                }
            }
        }
    } else {
        Add-Finding -CheckId "SCS-02" -Category "Security Score" `
            -Title "PPAC Security Score API not reachable via current session" `
            -Status "Info" -Impact "Info" `
            -Details "The PPAC Security Score API may require additional permissions or a different authentication method." `
            -Recommendation "Check manually: https://admin.powerplatform.microsoft.com/security" `
            -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
    }

    # Always include a direct link to the PPAC Security page
    Add-Finding -CheckId "SCS-03" -Category "Security Score" `
        -Title "Power Platform Admin Center — Security page" `
        -Status "Info" -Impact "Info" `
        -Details "Full security posture including official score, recommendations, and historical trends are available in the Admin Center." `
        -Recommendation "Navigate to: https://admin.powerplatform.microsoft.com/security" `
        -Reference "https://learn.microsoft.com/power-platform/admin/security/security-overview"
}

#endregion

#region ─── RAPPORTAGE ────────────────────────────────────────────────────────

function Show-SummaryReport {
    $duration = (Get-Date) - $Script:StartTime

    Write-Host "`n"
    Write-Host ("═" * 70) -ForegroundColor Cyan
    Write-Host "  ASSESSMENT RESULTS — ID: $($Script:AssessmentId)" -ForegroundColor Cyan
    Write-Host ("═" * 70) -ForegroundColor Cyan

    # Score
    $totalChecks = $Script:Score.Total
    $passScore   = $Script:Score.Pass
    $percentage  = if ($totalChecks -gt 0) { [math]::Round(($passScore / ($totalChecks - $Script:Score.Info)) * 100, 1) } else { 0 }

    $scoreColor = if ($percentage -ge 75) { "Green" } elseif ($percentage -ge 50) { "Yellow" } else { "Red" }
    $maturity = if ($percentage -ge 80) { "MATURE 🟢" } elseif ($percentage -ge 60) { "DEVELOPING 🟡" } elseif ($percentage -ge 40) { "INITIAL 🟠" } else { "CRITICAL 🔴" }

    Write-Host "`n  SECURITY SCORE: " -NoNewline -ForegroundColor White
    Write-Host "$percentage%" -ForegroundColor $scoreColor -NoNewline
    Write-Host "  |  MATURITY LEVEL: $maturity" -ForegroundColor White

    Write-Host "`n  ✅ Passed    : $($Script:Score.Pass)" -ForegroundColor Green
    Write-Host "  ⚠️  Warning   : $($Script:Score.Warn)" -ForegroundColor Yellow
    Write-Host "  ❌ Failed    : $($Script:Score.Fail)" -ForegroundColor Red
    Write-Host "  ℹ️  Info      : $($Script:Score.Info)" -ForegroundColor DarkGray
    Write-Host "  ⏱  Duration  : $($duration.Minutes)m $($duration.Seconds)s" -ForegroundColor DarkGray

    # Critical findings
    $critical = $Script:Findings | Where-Object { $_.Status -eq "Fail" -and $_.Impact -eq "Critical" }
    $high      = $Script:Findings | Where-Object { $_.Status -eq "Fail" -and $_.Impact -eq "High" }

    if (@($critical).Count -gt 0) {
        Write-Host "`n  🔴 CRITICAL FINDINGS (immediate action required):" -ForegroundColor Red
        foreach ($f in $critical) {
            Write-Host "     [$($f.CheckId)] $($f.Title)" -ForegroundColor Red
            Write-Host "     → $($f.Recommendation)" -ForegroundColor DarkGray
        }
    }

    if (@($high).Count -gt 0) {
        Write-Host "`n  🟠 HIGH-PRIORITY FINDINGS:" -ForegroundColor DarkYellow
        foreach ($f in $high) {
            Write-Host "     [$($f.CheckId)] $($f.Title)" -ForegroundColor DarkYellow
            Write-Host "     → $($f.Recommendation)" -ForegroundColor DarkGray
        }
    }

    Write-Host "`n  📚 REFERENCES:" -ForegroundColor DarkGray
    Write-Host "     • Microsoft Power Platform Security Checklist: learn.microsoft.com/power-platform/guidance/adoption/security-checklist" -ForegroundColor DarkGray
    Write-Host "     • CISA M365 Power Platform: cisa.gov/resources-tools/services/m365-power-platform" -ForegroundColor DarkGray
    Write-Host "     • Zero Trust for Power Platform: learn.microsoft.com/power-platform/guidance/adoption/security-posture-management" -ForegroundColor DarkGray
    Write-Host "     • CoE Starter Kit: learn.microsoft.com/power-platform/guidance/coe/overview" -ForegroundColor DarkGray

    Write-Host "`n" ("═" * 70) -ForegroundColor Cyan
}

function Export-HTMLReport {
    $timestamp = $Script:StartTime.ToString("yyyyMMdd_HHmmss")
    $fileName  = "PowerPlatform_SecurityAssessment_$($Script:AssessmentId)_$timestamp.html"
    $filePath  = Join-Path $OutputPath $fileName

    $totalChecks = $Script:Score.Total - $Script:Score.Info
    $percentage  = if ($totalChecks -gt 0) { [math]::Round(($Script:Score.Pass / $totalChecks) * 100, 1) } else { 0 }
    $maturity    = if ($percentage -ge 80) { "Mature" } elseif ($percentage -ge 60) { "Developing" } elseif ($percentage -ge 40) { "Initial" } else { "Critical" }
    $scoreColor  = if ($percentage -ge 75) { "#22c55e" } elseif ($percentage -ge 50) { "#f59e0b" } else { "#ef4444" }

    $rows = foreach ($f in $Script:Findings) {
        $statusIcon = switch ($f.Status) {
            "Pass" { "✅" }; "Warn" { "⚠️" }; "Fail" { "❌" }; "Info" { "ℹ️" }
        }
        $rowClass = switch ($f.Impact) {
            "Critical" { "impact-critical" }; "High" { "impact-high" }; "Medium" { "impact-medium" }; "Low" { "impact-low" }; default { "impact-info" }
        }
        $impactLabel = switch ($f.Impact) {
            "Critical" { '<span class="badge critical">CRITICAL</span>' }
            "High"     { '<span class="badge high">HIGH</span>' }
            "Medium"   { '<span class="badge medium">MEDIUM</span>' }
            "Low"      { '<span class="badge low">LOW</span>' }
            default    { '<span class="badge info-badge">INFO</span>' }
        }
        $refLink    = if ($f.Reference) { "<a href='$($f.Reference)' target='_blank'>📖 Docs</a>" } else { "" }
        $actionCell = if ($f.Status -eq 'Pass') { '<span class="badge action-ok" title="No action required">✅</span>' } elseif ($f.Status -eq 'Info') { '<span class="badge action-check" title="Check manually">🔍</span>' } elseif ($f.Status -in @('Fail','Warn')) { '<span class="badge action-fix" title="Action required">❌</span>' } else { '' }
        $actionKey  = if ($f.Status -eq 'Pass') { 'ok' } elseif ($f.Status -eq 'Info') { 'check' } else { 'fix' }
        @"
        <tr class='$rowClass' data-status='$($f.Status)' data-impact='$($f.Impact)' data-category='$($f.Category)' data-action='$actionKey'>
            <td><code>$($f.CheckId)</code></td>
            <td>$($f.Category)</td>
            <td>$($f.Title)</td>
            <td>$impactLabel</td>
            <td>$actionCell</td>
            <td class='small'>$($f.Details)</td>
            <td class='small'>$($f.Recommendation)</td>
            <td>$refLink</td>
        </tr>
"@
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Power Platform Security Assessment — $($Script:AssessmentId)</title>
<style>
  :root { --primary: #0078d4; --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: #1e293b; }
  header { background: linear-gradient(135deg, #0078d4 0%, #005a9e 100%); color: white; padding: 2rem 3rem; }
  header h1 { font-size: 1.8rem; font-weight: 700; }
  header p  { opacity: .8; margin-top: .3rem; font-size: .9rem; }
  .container { max-width: 1400px; margin: 2rem auto; padding: 0 2rem; }
  .scorecard { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
  .score-item { background: var(--card); border-radius: 12px; padding: 1.2rem; text-align: center; border: 1px solid var(--border); box-shadow: 0 1px 4px rgba(0,0,0,.06); }
  .score-item .value { font-size: 2.2rem; font-weight: 800; }
  .score-item .label { font-size: .8rem; color: #64748b; margin-top: .2rem; text-transform: uppercase; letter-spacing: .05em; }
  .pass-color  { color: #22c55e; } .warn-color  { color: #f59e0b; }
  .fail-color  { color: #ef4444; } .info-color  { color: #64748b; }
  .imp-critical-color { color: #dc2626; } .imp-high-color   { color: #ea580c; }
  .imp-medium-color   { color: #ca8a04; } .imp-low-color    { color: #16a34a; }
  .imp-info-color     { color: #64748b; }
  .main-score  { color: $scoreColor; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 12px; overflow: hidden; box-shadow: 0 1px 4px rgba(0,0,0,.06); }
  thead th { background: #1e293b; color: white; padding: .75rem 1rem; text-align: left; font-size: .8rem; text-transform: uppercase; letter-spacing: .05em; }
  tbody tr { border-bottom: 1px solid var(--border); transition: background .15s; }
  tbody tr:hover { background: #f1f5f9; }
  tbody td { padding: .7rem 1rem; font-size: .85rem; vertical-align: top; }
  tbody tr.impact-critical { border-left: 3px solid #dc2626; }
  tbody tr.impact-high     { border-left: 3px solid #ea580c; }
  tbody tr.impact-medium   { border-left: 3px solid #ca8a04; }
  tbody tr.impact-low      { border-left: 3px solid #16a34a; }
  tbody tr.impact-info     { border-left: 3px solid #64748b; }
  .badge { display: inline-block; padding: .15rem .5rem; border-radius: 4px; font-size: .72rem; font-weight: 700; }
  .badge.critical { background: #fef2f2; color: #dc2626; }
  .badge.high     { background: #fff7ed; color: #ea580c; }
  .badge.medium   { background: #fefce8; color: #ca8a04; }
  .badge.low      { background: #f0fdf4; color: #16a34a; }
  .badge.info-badge  { background: #f8fafc; color: #64748b; }
  .badge.action-ok    { background: #f0fdf4; color: #16a34a; }
  .badge.action-check { background: #eff6ff; color: #2563eb; }
  .badge.action-fix   { background: #fef2f2; color: #dc2626; }
  .small { font-size: .78rem; color: #475569; }
  code  { background: #f1f5f9; padding: .1rem .3rem; border-radius: 4px; font-size: .8rem; }
  a { color: var(--primary); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .filter-bar { background: var(--card); border-radius: 12px; padding: 1rem 1.5rem; margin-bottom: 1.5rem; border: 1px solid var(--border); display: flex; flex-wrap: wrap; align-items: center; gap: .75rem; }
  .filter-bar label { font-size: .8rem; color: #64748b; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .filter-bar select, .filter-bar input[type=text] { border: 1px solid var(--border); border-radius: 6px; padding: .35rem .65rem; font-size: .85rem; background: var(--bg); color: #1e293b; min-width: 130px; }
  .filter-bar select:focus, .filter-bar input[type=text]:focus { outline: 2px solid var(--primary); border-color: var(--primary); }
  .filter-bar button { padding: .35rem .85rem; border-radius: 6px; border: 1px solid var(--border); background: #f1f5f9; color: #475569; font-size: .82rem; cursor: pointer; }
  .filter-bar button:hover { background: #e2e8f0; }
  .filter-bar .filter-count { margin-left: auto; font-size: .82rem; color: #64748b; white-space: nowrap; }
  .maturity-bar { background: var(--card); border-radius: 12px; padding: 1.5rem; margin-bottom: 2rem; border: 1px solid var(--border); display: flex; align-items: center; gap: 2rem; }
  .maturity-bar .big-score { font-size: 3rem; font-weight: 900; color: $scoreColor; }
  .maturity-bar .meta h2  { font-size: 1.2rem; }
  .maturity-bar .meta p   { color: #64748b; font-size: .85rem; }
  .progress-outer { background: #e2e8f0; border-radius: 999px; height: 12px; width: 300px; }
  .progress-inner { background: $scoreColor; height: 100%; border-radius: 999px; width: $percentage%; }
  footer { text-align: center; padding: 2rem; color: #94a3b8; font-size: .8rem; }
</style>
</head>
<body>
<header>
  <h1>🛡️ Power Platform Security Assessment</h1>
  <p>Tenant: $(if ($Script:TenantId) { $Script:TenantId } else { $Script:AssessmentId }) &nbsp;|&nbsp; Generated: $($Script:StartTime.ToString('dd-MM-yyyy HH:mm:ss')) &nbsp;|&nbsp; Cloud: $(switch ($Endpoint) { 'prod' { 'Commercial' }; 'usgov' { 'US Government (GCC)' }; 'usgovhigh' { 'US Government GCC High' }; 'dod' { 'US DoD' }; 'china' { 'China (21Vianet)' }; default { $Endpoint } })</p>
</header>
<div class="container">
  <div class="maturity-bar">
    <div class="big-score">$percentage%</div>
    <div class="meta">
      <h2>Maturity Level: $maturity</h2>
      <p>Based on Zero Trust Framework | Microsoft Security Best Practices | CISA Guidance</p>
      <div class="progress-outer" style="margin-top:.6rem"><div class="progress-inner"></div></div>
    </div>
  </div>
  <div class="scorecard">
    <div class="score-item"><div class="value main-score">$percentage%</div><div class="label">Security Score</div></div>
    <div class="score-item"><div class="value imp-info-color">$($Script:ImpactScore.Info)</div><div class="label">ℹ️ Info</div></div>
    <div class="score-item"><div class="value imp-low-color">$($Script:ImpactScore.Low)</div><div class="label">🟢 Low</div></div>
    <div class="score-item"><div class="value imp-medium-color">$($Script:ImpactScore.Medium)</div><div class="label">🟡 Medium</div></div>
    <div class="score-item"><div class="value imp-high-color">$($Script:ImpactScore.High)</div><div class="label">🟠 High</div></div>
    <div class="score-item"><div class="value imp-critical-color">$($Script:ImpactScore.Critical)</div><div class="label">🔴 Critical</div></div>
    <div class="score-item"><div class="value" style="color:#1e293b">$($Script:Score.Total)</div><div class="label">Total checks</div></div>
  </div>
  <div class="filter-bar">
    <label for="filterAction">Action</label>
    <select id="filterAction"><option value="">All</option><option value="fix">❌ Action required</option><option value="check">🔍 Check</option><option value="ok">✅ No action</option></select>
    <label for="filterStatus">Status</label>
    <select id="filterStatus"><option value="">All</option><option>Pass</option><option>Warn</option><option>Fail</option><option>Info</option></select>
    <label for="filterImpact">Impact</label>
    <select id="filterImpact"><option value="">All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
    <label for="filterCategory">Category</label>
    <select id="filterCategory"><option value="">All</option></select>
    <label for="filterText">Search</label>
    <input type="text" id="filterText" placeholder="ID, title, details…" style="min-width:200px">
    <button onclick="clearFilters()">Clear</button>
    <span class="filter-count" id="filterCount"></span>
  </div>
  <table id="findingsTable">
    <thead>
      <tr>
        <th>ID</th><th>Category</th><th>Finding</th><th>Impact</th><th>Action</th>
        <th>Details</th><th>Recommendation</th><th>Ref</th>
      </tr>
    </thead>
    <tbody>
      $($rows -join "`n")
    </tbody>
  </table>
</div>
<footer>
  Power Platform Security Assessment v$($Script:Version) &nbsp;|&nbsp;
  <a href="https://learn.microsoft.com/power-platform/guidance/adoption/security-checklist">Microsoft Security Checklist</a> &nbsp;|&nbsp;
  <a href="https://learn.microsoft.com/power-platform/guidance/adoption/security-posture-management">Zero Trust for Power Platform</a> &nbsp;|&nbsp;
  <a href="https://learn.microsoft.com/power-platform/guidance/coe/overview">CoE Starter Kit</a>
</footer>
<script>
(function () {
  var rows = Array.from(document.querySelectorAll('#findingsTable tbody tr'));
  var cats = rows.map(function(r){ return r.dataset.category; }).filter(Boolean);
  cats = cats.filter(function(v,i,a){ return a.indexOf(v)===i; }).sort();
  var catSel = document.getElementById('filterCategory');
  cats.forEach(function(c){ var o = document.createElement('option'); o.value = c; o.textContent = c; catSel.appendChild(o); });

  function applyFilters() {
    var action   = document.getElementById('filterAction').value.toLowerCase();
    var status   = document.getElementById('filterStatus').value.toLowerCase();
    var impact   = document.getElementById('filterImpact').value.toLowerCase();
    var category = document.getElementById('filterCategory').value.toLowerCase();
    var text     = document.getElementById('filterText').value.toLowerCase();
    var visible  = 0;
    rows.forEach(function(row) {
      var match =
        (!action   || row.dataset.action.toLowerCase()   === action)   &&
        (!status   || row.dataset.status.toLowerCase()   === status)   &&
        (!impact   || row.dataset.impact.toLowerCase()   === impact)   &&
        (!category || row.dataset.category.toLowerCase() === category) &&
        (!text     || row.textContent.toLowerCase().indexOf(text) !== -1);
      row.style.display = match ? '' : 'none';
      if (match) visible++;
    });
    document.getElementById('filterCount').textContent = visible + ' / ' + rows.length + ' findings';
  }

  function clearFilters() {
    document.getElementById('filterAction').value = '';
    document.getElementById('filterStatus').value = '';
    document.getElementById('filterImpact').value = '';
    document.getElementById('filterCategory').value = '';
    document.getElementById('filterText').value = '';
    applyFilters();
  }
  window.clearFilters = clearFilters;

  document.getElementById('filterAction').addEventListener('change', applyFilters);
  document.getElementById('filterStatus').addEventListener('change', applyFilters);
  document.getElementById('filterImpact').addEventListener('change', applyFilters);
  document.getElementById('filterCategory').addEventListener('change', applyFilters);
  document.getElementById('filterText').addEventListener('input', applyFilters);
  applyFilters();
})();
</script>
</body>
</html>
"@

    try {
        $html | Out-File -FilePath $filePath -Encoding UTF8 -Force
        Write-Host "`n  📄 HTML report saved: $filePath" -ForegroundColor Green
        Start-Process $filePath
    } catch {
        Write-Host "`n  ❌ Failed to save report: $_" -ForegroundColor Red
    }
}

function Export-CSVReport {
    $timestamp = $Script:StartTime.ToString("yyyyMMdd_HHmmss")
    $fileName  = "PowerPlatform_SecurityAssessment_$($Script:AssessmentId)_$timestamp.csv"
    $filePath  = Join-Path $OutputPath $fileName
    $Script:Findings | Export-Csv -Path $filePath -NoTypeInformation -Encoding UTF8 -Force
    Write-Host "  📊 CSV export saved: $filePath" -ForegroundColor DarkGray
}

#endregion

#region ─── MAIN PROGRAM ──────────────────────────────────────────────────────

function Invoke-Assessment {
    Write-Banner

    # Modules
    if (-not $SkipModuleCheck) { Initialize-Modules }

    # Connect
    if (-not $SkipConnect) { Connect-ToPowerPlatform }

    Write-Host "`n  🔍 Assessment started — running checks...`n" -ForegroundColor White

    # Run all domain checks
    $environments = Test-TenantAndEnvironments
    $dlpPolicies  = Test-DLPPolicies -Environments $environments
    Test-TenantIsolation
    Test-AppsAndFlows
    Test-CustomConnectors
    Test-AdminRoles
    Test-AuditAndMonitoring
    Test-ManagedEnvironments   -Environments $environments
    Test-DataverseAuditing      -Environments $environments
    Test-ConditionalAccess
    Test-PPACSecurityScore

    # Show report
    Show-SummaryReport

    # Exports
    Export-CSVReport
    if ($ExportHTML) { Export-HTMLReport }

    if (-not $ExportHTML) {
        Write-Host "  💡 Tip: Use -ExportHTML for an interactive HTML report." -ForegroundColor DarkGray
        Write-Host "     Example: .\Invoke-PowerPlatformSecurityAssessment.ps1 -ExportHTML -OutputPath 'C:\Reports'`n" -ForegroundColor DarkGray
    }

    # Return the findings object for further processing
    return $Script:Findings
}

# ── Start ────────────────────────────────────────────────────────────────────
$global:PPAssessmentResults = Invoke-Assessment
Write-Host "  ✅ Assessment complete. Results available in: `$PPAssessmentResults`n" -ForegroundColor Green

#endregion
