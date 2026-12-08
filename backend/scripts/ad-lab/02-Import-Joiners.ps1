#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Joiner: provisions new hires from an HR CSV with birthright groups for their role.
.DESCRIPTION
    - Username = first initial + last name (lowercase), e.g. jhassan.
    - Random first password, must change at next logon. Passwords are never written to disk
      or printed. Hand them over through your normal secure channel.
    - Groups come only from the role in roles.psd1 (RBAC), never per person.
    - -PlantFinding adds one deliberate over-privilege (a marketing user in GG-Finance-Approvers)
      so the access report has something to find.
.EXAMPLE
    .\02-Import-Joiners.ps1 -CsvPath .\hr_new_hires.csv -WhatIf
    .\02-Import-Joiners.ps1 -CsvPath .\hr_new_hires.csv -PlantFinding
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$CsvPath,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'roles.psd1'),
    [string]$CompanyOU  = 'Assafwah',
    [switch]$PlantFinding
)

$ErrorActionPreference = 'Stop'
$config   = Import-PowerShellDataFile $ConfigPath
$domain   = Get-ADDomain
$usersDN  = "OU=Users,OU=$CompanyOU,$($domain.DistinguishedName)"
$upnSuffix = $domain.DNSRoot

function New-RandomPassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_'.ToCharArray()
    $bytes = [byte[]]::new(20)
    ([System.Security.Cryptography.RNGCryptoServiceProvider]::new()).GetBytes($bytes)
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

$results = foreach ($row in Import-Csv $CsvPath) {
    $role = $config.Roles[$row.Role]
    if (-not $role) {
        Write-Warning "Unknown role '$($row.Role)' for $($row.EmployeeId). Skipped. Fix the HR record, not the script."
        continue
    }

    $sam = ($row.FirstName.Substring(0,1) + $row.LastName).ToLower() -replace '[^a-z0-9]', ''
    $path = "OU=$($role.Department),$usersDN"

    if (Get-ADUser -Filter "EmployeeID -eq '$($row.EmployeeId)'" -ErrorAction SilentlyContinue) {
        Write-Host "Exists      $sam ($($row.EmployeeId)), skipped" -ForegroundColor Yellow
        continue
    }

    if ($PSCmdlet.ShouldProcess($sam, "Create user in $path with role $($row.Role)")) {
        $secure = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        $params = @{
            Name                  = "$($row.FirstName) $($row.LastName)"
            GivenName             = $row.FirstName
            Surname               = $row.LastName
            SamAccountName        = $sam
            UserPrincipalName     = "$sam@$upnSuffix"
            EmployeeID            = $row.EmployeeId
            Department            = $role.Department
            Title                 = $row.Role
            Path                  = $path
            AccountPassword       = $secure
            ChangePasswordAtLogon = $true
            Enabled               = $true
            Description           = "Joiner $(Get-Date -Format yyyy-MM-dd) from HR feed"
        }
        New-ADUser @params

        if ($row.Manager) {
            $mgr = Get-ADUser -Filter "EmployeeID -eq '$($row.Manager)'" -ErrorAction SilentlyContinue
            if ($mgr) { Set-ADUser $sam -Manager $mgr }
        }

        foreach ($g in $role.Groups) { Add-ADGroupMember -Identity $g -Members $sam }
        Write-Host "Created     $sam  [$($row.Role)]  groups: $($role.Groups -join ', ')" -ForegroundColor Green

        [pscustomobject]@{ EmployeeId = $row.EmployeeId; SamAccountName = $sam; Role = $row.Role; Groups = $role.Groups -join ';'; Created = Get-Date -Format s }
    }
}

if ($PlantFinding -and $PSCmdlet.ShouldProcess('mreed', 'Plant over-privilege finding (GG-Finance-Approvers)')) {
    Add-ADGroupMember -Identity 'GG-Finance-Approvers' -Members 'mreed' -ErrorAction SilentlyContinue
    Write-Host "Planted finding: mreed (Marketing) is in GG-Finance-Approvers. Find it with 05-Get-AccessReport.ps1" -ForegroundColor Magenta
}

if ($results) {
    $out = Join-Path $PSScriptRoot "joiners-$(Get-Date -Format yyyyMMdd-HHmm).csv"
    $results | Export-Csv $out -NoTypeInformation
    Write-Host "`nProvisioning record: $out"
}
