#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Access audit report: the evidence an access review or auditor starts from.
.DESCRIPTION
    Writes CSVs to -OutDir and prints a summary:
      stale-accounts.csv        enabled, no logon in -StaleDays (or never)
      disabled-with-groups.csv  disabled but still in groups (leaver not finished)
      privileged-members.csv    everyone in a privileged group (review every quarter)
      password-never-expires.csv
      rbac-drift.csv            group memberships that the user's role does NOT grant
                                (finds the planted mreed -> GG-Finance-Approvers finding)
.EXAMPLE
    .\05-Get-AccessReport.ps1 -OutDir .\evidence -StaleDays 90
#>
[CmdletBinding()]
param(
    [string]$OutDir     = (Join-Path $PSScriptRoot 'evidence'),
    [int]$StaleDays     = 90,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'roles.psd1')
)

$ErrorActionPreference = 'Stop'
$config  = Import-PowerShellDataFile $ConfigPath
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$cutoff  = (Get-Date).AddDays(-$StaleDays)
$users   = Get-ADUser -Filter * -Properties LastLogonDate, Enabled, MemberOf, PasswordNeverExpires, Title, Department, WhenCreated

# 1. Stale (ignore accounts created inside the window)
$stale = $users | Where-Object {
    $_.Enabled -and $_.WhenCreated -lt $cutoff -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $cutoff)
} | Select-Object SamAccountName, Department, Title, LastLogonDate, WhenCreated

# 2. Disabled but still holding groups
$disabledWithGroups = $users | Where-Object { -not $_.Enabled -and $_.MemberOf.Count -gt 0 } |
    Select-Object SamAccountName, Department, @{n='Groups';e={($_.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ';'}}

# 3. Privileged group members (recursive)
$privileged = foreach ($g in $config.PrivilegedGroups) {
    if (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue) {
        Get-ADGroupMember $g -Recursive | Where-Object objectClass -eq 'user' | ForEach-Object {
            [pscustomobject]@{ Group = $g; SamAccountName = $_.SamAccountName; Name = $_.Name }
        }
    }
}

# 4. Passwords that never expire
$neverExpires = $users | Where-Object { $_.Enabled -and $_.PasswordNeverExpires } |
    Select-Object SamAccountName, Department, Title

# 5. RBAC drift: groups held that the role does not grant
$managed = @($config.Roles.Values | ForEach-Object { $_.Groups }) | Sort-Object -Unique
$drift = foreach ($u in $users | Where-Object { $_.Enabled -and $_.Title -and $config.Roles[$_.Title] }) {
    $allowed = $config.Roles[$u.Title].Groups
    foreach ($dn in $u.MemberOf) {
        $name = ($dn -split ',')[0] -replace '^CN='
        if ($name -in $managed -and $name -notin $allowed) {
            [pscustomobject]@{ SamAccountName = $u.SamAccountName; Role = $u.Title; ExtraGroup = $name; Recommendation = 'Remove, or raise an approved access request' }
        }
    }
}

$stale              | Export-Csv (Join-Path $OutDir 'stale-accounts.csv') -NoTypeInformation
$disabledWithGroups | Export-Csv (Join-Path $OutDir 'disabled-with-groups.csv') -NoTypeInformation
$privileged         | Export-Csv (Join-Path $OutDir 'privileged-members.csv') -NoTypeInformation
$neverExpires       | Export-Csv (Join-Path $OutDir 'password-never-expires.csv') -NoTypeInformation
$drift              | Export-Csv (Join-Path $OutDir 'rbac-drift.csv') -NoTypeInformation

Write-Host "Access report $(Get-Date -Format yyyy-MM-dd)  ($($users.Count) accounts)" -ForegroundColor Cyan
$summary = [ordered]@{
    "Stale (>$StaleDays d)"        = @($stale).Count
    'Disabled still in groups'     = @($disabledWithGroups).Count
    'Privileged memberships'       = @($privileged).Count
    'Password never expires'       = @($neverExpires).Count
    'RBAC drift (extra groups)'    = @($drift).Count
}
$summary.GetEnumerator() | ForEach-Object { '{0,-28}{1}' -f ($_.Key + ':'), $_.Value }
if ($drift) { $drift | Format-Table -AutoSize }
Write-Host "CSVs written to $OutDir"
