#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Leaver: disables the account, records then removes all group memberships, moves it to
    the Disabled OU and stamps who/when/ticket. The account is kept (not deleted) for audit;
    delete after your retention period.
.EXAMPLE
    .\04-Remove-Leaver.ps1 -SamAccountName mreed -Ticket RITM0042 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SamAccountName,
    [Parameter(Mandatory)][ValidatePattern('^(RITM|INC|CHG|NURIS-)\w+')][string]$Ticket,
    [string]$CompanyOU = 'Assafwah',
    [string]$RecordDir = (Join-Path $PSScriptRoot 'evidence')
)

$ErrorActionPreference = 'Stop'
$user = Get-ADUser $SamAccountName -Properties MemberOf, Title, Department
$groups = $user.MemberOf | ForEach-Object { (Get-ADGroup $_).Name }

# 1. Record first, so the change is auditable and reversible
New-Item -ItemType Directory -Force -Path $RecordDir | Out-Null
$record = [pscustomobject]@{
    SamAccountName = $SamAccountName
    Title          = $user.Title
    Department     = $user.Department
    GroupsRemoved  = $groups -join ';'
    Ticket         = $Ticket
    By             = $env:USERNAME
    When           = Get-Date -Format s
}
$recordPath = Join-Path $RecordDir "leaver-$SamAccountName-$(Get-Date -Format yyyyMMdd).csv"

if ($PSCmdlet.ShouldProcess($SamAccountName, "Offboard ($Ticket): disable, remove $($groups.Count) groups, move to Disabled")) {
    $record | Export-Csv $recordPath -NoTypeInformation

    # 2. Disable and scramble the password (blocks sign-in and existing password reuse)
    Disable-ADAccount $SamAccountName
    $bytes = [byte[]]::new(32); ([System.Security.Cryptography.RNGCryptoServiceProvider]::new()).GetBytes($bytes)
    Set-ADAccountPassword $SamAccountName -Reset -NewPassword (ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force)

    # 3. Remove every group except Domain Users (primary group can't be removed)
    foreach ($g in $groups) { Remove-ADGroupMember -Identity $g -Members $SamAccountName -Confirm:$false }

    # 4. Move and stamp
    $disabledOU = "OU=Disabled,OU=$CompanyOU,$((Get-ADDomain).DistinguishedName)"
    Move-ADObject -Identity $user.DistinguishedName -TargetPath $disabledOU
    Set-ADUser $SamAccountName -Description "Leaver $(Get-Date -Format yyyy-MM-dd) $Ticket by $env:USERNAME"

    Write-Host "Offboarded $SamAccountName. Record: $recordPath" -ForegroundColor Green
    Write-Host "Next: revoke cloud sessions (Entra/Okta), remove from apps outside AD, rotate any shared secrets they knew." -ForegroundColor Yellow
}
