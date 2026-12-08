#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Mover: changes a user's role. Adds the new role's groups AND removes groups that only
    belonged to the old role, in the same run, so access does not pile up (access creep).
.EXAMPLE
    .\03-Move-User.ps1 -SamAccountName jhassan -NewRole HR-Generalist -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [Parameter(Mandatory)][string]$NewRole,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'roles.psd1'),
    [string]$CompanyOU  = 'Assafwah'
)

$ErrorActionPreference = 'Stop'
$config  = Import-PowerShellDataFile $ConfigPath
$newDef  = $config.Roles[$NewRole]
if (-not $newDef) { throw "Unknown role '$NewRole'. Valid: $($config.Roles.Keys -join ', ')" }

$user    = Get-ADUser $SamAccountName -Properties Title, MemberOf
$oldRole = $user.Title

# Every group that any role grants = groups this process manages
$managed = @($config.Roles.Values | ForEach-Object { $_.Groups }) | Sort-Object -Unique
$current = $user.MemberOf | ForEach-Object { (Get-ADGroup $_).Name }

$toAdd    = $newDef.Groups | Where-Object { $_ -notin $current }
$toRemove = $current | Where-Object { $_ -in $managed -and $_ -notin $newDef.Groups }
$unmanaged = $current | Where-Object { $_ -notin $managed }

Write-Host "Mover $SamAccountName : $oldRole -> $NewRole" -ForegroundColor Cyan
Write-Host "  add:    $($toAdd -join ', ')"
Write-Host "  remove: $($toRemove -join ', ')"
if ($unmanaged) {
    Write-Warning "Groups outside RBAC (review these by hand, they need an approved request): $($unmanaged -join ', ')"
}

if ($PSCmdlet.ShouldProcess($SamAccountName, "Move to role $NewRole")) {
    foreach ($g in $toAdd)    { Add-ADGroupMember    -Identity $g -Members $SamAccountName }
    foreach ($g in $toRemove) { Remove-ADGroupMember -Identity $g -Members $SamAccountName -Confirm:$false }

    $targetOU = "OU=$($newDef.Department),OU=Users,OU=$CompanyOU,$((Get-ADDomain).DistinguishedName)"
    Move-ADObject -Identity $user.DistinguishedName -TargetPath $targetOU
    Set-ADUser $SamAccountName -Title $NewRole -Department $newDef.Department `
        -Description "Mover $(Get-Date -Format yyyy-MM-dd): $oldRole -> $NewRole"
    Write-Host "Done." -ForegroundColor Green
}
