<#
.SYNOPSIS
    Cloud version of the access report: lists Entra ID users with no MFA method registered,
    plus admins, using Microsoft Graph. Read-only.
.DESCRIPTION
    Requires: Install-Module Microsoft.Graph.Reports, Microsoft.Graph.Identity.DirectoryManagement -Scope CurrentUser
    Permissions (delegated, consented in YOUR lab tenant): AuditLog.Read.All, UserAuthenticationMethod.Read.All, RoleManagement.Read.Directory
    The registration-details report needs Entra ID P1/P2 (free trial / developer tenant works).
.EXAMPLE
    .\06-Get-EntraUsersWithoutMfa.ps1 -OutDir .\evidence
#>
[CmdletBinding()]
param([string]$OutDir = (Join-Path $PSScriptRoot 'evidence'))

$ErrorActionPreference = 'Stop'
Connect-MgGraph -Scopes 'AuditLog.Read.All','UserAuthenticationMethod.Read.All','RoleManagement.Read.Directory' -NoWelcome
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$details = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

$noMfa = $details | Where-Object { -not $_.IsMfaRegistered } |
    Select-Object UserPrincipalName, UserDisplayName, IsAdmin, @{n='Methods';e={$_.MethodsRegistered -join ';'}}

$admins = $details | Where-Object IsAdmin |
    Select-Object UserPrincipalName, IsMfaRegistered, @{n='Methods';e={$_.MethodsRegistered -join ';'}},
        @{n='PhishingResistant';e={ [bool]($_.MethodsRegistered | Where-Object { $_ -in 'fido2','windowsHelloForBusiness','passKeyDeviceBound','passKeyDeviceBoundAuthenticator' }) }}

$noMfa  | Export-Csv (Join-Path $OutDir 'entra-no-mfa.csv') -NoTypeInformation
$admins | Export-Csv (Join-Path $OutDir 'entra-admins-mfa.csv') -NoTypeInformation

Write-Host "Users without MFA: $(@($noMfa).Count) of $(@($details).Count)" -ForegroundColor Cyan
Write-Host "Admins without MFA: $(@($noMfa | Where-Object IsAdmin).Count)" -ForegroundColor $(if (@($noMfa | Where-Object IsAdmin).Count) {'Red'} else {'Green'})
Write-Host "Admins without phishing-resistant MFA: $(@($admins | Where-Object { -not $_.PhishingResistant }).Count)"
Disconnect-MgGraph | Out-Null
