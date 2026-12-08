#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Builds the lab company structure: department OUs, a Disabled OU, a tier-0 admin OU
    and every role-based security group listed in roles.psd1.
.DESCRIPTION
    Idempotent: safe to run again, it only creates what is missing.
    RBAC rule: permissions go to groups, people go into groups.
.EXAMPLE
    .\01-New-LabStructure.ps1 -WhatIf
    .\01-New-LabStructure.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'roles.psd1'),
    [string]$CompanyOU  = 'Assafwah'
)

$ErrorActionPreference = 'Stop'
$config   = Import-PowerShellDataFile $ConfigPath
$domainDN = (Get-ADDomain).DistinguishedName
$rootDN   = "OU=$CompanyOU,$domainDN"

function Confirm-OU {
    param([string]$Name, [string]$Path)
    $dn = "OU=$Name,$Path"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($dn, 'Create OU')) {
            New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true
            Write-Host "Created OU  $dn" -ForegroundColor Green
        }
    }
    return $dn
}

# Top level and functional OUs
Confirm-OU -Name $CompanyOU -Path $domainDN | Out-Null
$usersDN    = Confirm-OU -Name 'Users'    -Path $rootDN
$groupsDN   = Confirm-OU -Name 'Groups'   -Path $rootDN
$disabledDN = Confirm-OU -Name 'Disabled' -Path $rootDN
$adminsDN   = Confirm-OU -Name 'Admins-T0' -Path $rootDN   # separate admin accounts (tiering)

foreach ($dept in $config.Departments) {
    Confirm-OU -Name $dept -Path $usersDN | Out-Null
}

# Every group referenced by a role, plus the tier-0 admin group
$groupNames = @($config.Roles.Values | ForEach-Object { $_.Groups }) + 'GG-T0-Admins' | Sort-Object -Unique
foreach ($g in $groupNames) {
    if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($g, 'Create global security group')) {
            New-ADGroup -Name $g -GroupScope Global -GroupCategory Security -Path $groupsDN `
                -Description "Lab RBAC group. Managed by roles.psd1, do not add members by hand."
            Write-Host "Created group $g" -ForegroundColor Green
        }
    }
}

Write-Host "`nStructure ready under $rootDN" -ForegroundColor Cyan
Write-Host "Disabled OU: $disabledDN"
Write-Host "Admin OU:    $adminsDN"
