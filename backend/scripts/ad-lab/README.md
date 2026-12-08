# Active Directory + PowerShell lab

This is Project 0 of the IAM Projects track: the Active Directory foundation that most IAM analyst job posts still ask for. It is the on-prem version of what the live app's Joiner/Mover/Leaver, RBAC and Access review modules do in the browser.

All names are fictional. The domain is `lab.assafwah.local`. Run it only in an isolated lab VM.

## What you build

| Step | Script | IAM skill it proves |
|---|---|---|
| 1 | `01-New-LabStructure.ps1` | OUs per department, role-based security groups (RBAC), a separate admin OU (tiering) |
| 2 | `02-Import-Joiners.ps1` | Bulk provisioning from an HR CSV, birthright groups by role, random first password, must change at logon |
| 3 | `03-Move-User.ps1` | Mover: new role groups are added and **old role groups are removed in the same run** (no access creep) |
| 4 | `04-Remove-Leaver.ps1` | Leaver: disable, strip groups (saved to a record first), move to Disabled OU, stamp the description |
| 5 | `05-Get-AccessReport.ps1` | Audit report: stale accounts, disabled accounts still in groups, privileged group members, passwords that never expire |
| 6 | `06-Get-EntraUsersWithoutMfa.ps1` | Cloud version: Microsoft Graph report of users with no MFA method registered |
| 7 | Over-privilege scenario | `02-Import-Joiners.ps1 -PlantFinding` puts one marketing user in `GG-Finance-Approvers`. Find it with `05` and fix it |

## Lab setup (about 1 hour)

1. Download a Windows Server 2022/2025 evaluation ISO (180-day free license) and create a VM (2 vCPU, 4 GB RAM) in Hyper-V, Proxmox or VirtualBox.
2. In PowerShell (as admin):
   ```powershell
   Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName lab.assafwah.local -DomainNetbiosName LAB -InstallDns
   ```
3. After the reboot, copy this folder to the server and run the scripts in order:
   ```powershell
   .\01-New-LabStructure.ps1
   .\02-Import-Joiners.ps1 -CsvPath .\hr_new_hires.csv -PlantFinding
   .\03-Move-User.ps1 -SamAccountName jhassan -NewRole HR-Generalist
   .\04-Remove-Leaver.ps1 -SamAccountName mreed -Ticket RITM0042
   .\05-Get-AccessReport.ps1 -OutDir .\evidence
   ```
4. Take screenshots of ADUC (OUs, groups, a user's Member Of tab) and keep the CSVs in `evidence/`.

All scripts accept `-WhatIf` where they change something. Run that first. It is the dry-run habit interviewers like to hear about.

## Interview talking points

- *"I built an AD lab with department OUs and role-based security groups, then provisioned 12 users from an HR CSV with PowerShell."*
- *"My mover script removes the old role's groups in the same run, because access creep comes from movers who only ever gain access."*
- *"Before disabling a leaver I export their group memberships to a record, so the change is auditable and reversible."*
- *"My weekly report flags stale accounts, disabled users still in groups and everyone in a privileged group, the same checks an access review starts from."*

## How it maps

| Here (AD) | Live app | Entra ID | Okta |
|---|---|---|---|
| OU + security group | Role matrix | Groups / administrative units | Groups |
| `02` joiner | Joiner | Lifecycle workflows / SCIM from HR | Lifecycle Management (HR as a source) |
| `03` mover | Mover | Dynamic groups + lifecycle workflow | Group rules |
| `04` leaver | Leaver | Lifecycle workflows, revoke sessions | Deactivate user |
| `05` report | Controls lab C1, C10, C12 | Access reviews, sign-in logs | Reports, Identity Governance |
