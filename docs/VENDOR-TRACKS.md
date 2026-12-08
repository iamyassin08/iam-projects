# Vendor tracks and role tracks

Specialize. Employers hire entry-level IAM people who can get productive on *their* platform. Knowing one vendor deeply beats knowing five a little. The concepts in this project carry over, and only the console changes.

## 1. Same concept, each vendor's name for it

| Project module | Microsoft Entra ID | Okta | SailPoint (IGA) | CyberArk (PAM) | Ping Identity | Keycloak / Authentik |
|---|---|---|---|---|---|---|
| Joiner · Mover · Leaver | Lifecycle workflows, HR-driven provisioning | Lifecycle Management, HR as a source | Identity lifecycle, joiner/mover/leaver events | — | PingOne provisioning | Event listeners / API + automation |
| SCIM 2.0 | Enterprise app provisioning (SCIM) | SCIM provisioning | Connectors / SCIM connector | — | SCIM | SCIM via extension / API |
| Role matrix, SoD | Groups, app roles, entitlement management | Groups, group rules | Roles, SoD policies, role modeling | — | Groups, roles | Groups, realm/client roles |
| Access requests | Entitlement management access packages | Okta Identity Governance requests | Access requests, approvals | Access requests to safes | — | — |
| Access reviews | Access reviews | OIG access certifications | Certification campaigns | — | — | Manual / custom |
| SSO (OIDC, SAML) | Enterprise apps, app registrations | App integrations (OIDC/SAML) | — | — | PingFederate / PingOne SSO | Clients / providers |
| MFA & Conditional Access | Conditional Access, authentication strengths | Authentication policies, adaptive MFA | — | MFA on vault access | PingOne MFA, risk policies | Flows / authenticator stages + policies |
| JIT & break-glass | PIM, emergency access accounts | Okta Privileged Access | — | JIT access, dual control | — | Policies + automation |
| Credential vault | Key Vault (secrets), LAPS | — | — | Vault, CPM rotation, PSM sessions | — | (pair with Vault / OpenBao) |
| Cloud IAM | Azure RBAC + PIM | AWS/Azure integrations | Cloud entitlement mgmt | Cloud entitlements | — | — |
| Identity threat detection | ID Protection, sign-in logs + KQL | ThreatInsight, System Log | Identity risk / AI | Privileged threat analytics | PingOne Protect | Event logs → SIEM |
| AD lab (`backend/scripts/ad-lab`) | Entra Connect sync from AD | AD agent | AD connector | Domain admin vaulting | PingDirectory / AD | LDAP user federation |

**Recommended path for this portfolio:** go deep on **Entra ID** first (SC-300; free developer/trial tenant; most job posts), then **Okta** (Okta Certified Professional). Add SailPoint or CyberArk only if you target IGA or PAM roles specifically.

## 2. Role tracks: one resume per target role

Read each job post and mirror its keywords. Lead with the projects that match the role.

| Target role | Lead with these projects | Keywords to use (when true) | Certs that help |
|---|---|---|---|
| **IAM Analyst** | 1 Lifecycle, 2 RBAC, 6 Access reviews, AD lab | provisioning, deprovisioning, JML, RBAC, least privilege, access reviews, UAR, SOX, HIPAA, ServiceNow tickets, Active Directory, audit evidence | Security+, SC-300 |
| **IAM Engineer** | 3 SSO, 4 MFA/CA, 9 Keycloak, 10 Automation, SCIM | OIDC, OAuth 2.0, SAML, SCIM, Conditional Access, PowerShell, Python, REST APIs, Microsoft Graph, Terraform, CI/CD | SC-300, Okta Certified Professional / Administrator |
| **IGA Analyst / Engineer** | 2 Role matrix + SoD, 6 Reviews, Risk & reconciliation | identity governance, certification campaigns, role mining/modeling, SoD, orphan accounts, aggregation, SailPoint | SailPoint ISC/IIQ (later) |
| **PAM Analyst / Engineer** | 5 JIT + vault, 7 Cloud IAM, SSH access review | privileged access, zero standing privilege, break-glass, credential rotation, session monitoring, CyberArk, PIM | CyberArk Defender (later) |
| **Cloud IAM / Security** | 7 Cloud IAM, 8 Threat detection, 4 CA | AWS IAM policies, permissions boundaries, Azure RBAC, PIM, KQL, MITRE ATT&CK | SC-300, AZ-500 / AWS Security |

## 3. Study split

About 40% concepts, 40% building and documenting projects, 20% certifications. A certification helps recruiters find you; being able to explain a project you built is what gets you hired.
