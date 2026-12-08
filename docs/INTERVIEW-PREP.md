# IAM interview prep, answered with this project

IAM interviews repeat the same core questions. Hiring managers care more about whether you can explain *why* than about memorized definitions. Every answer below points to a module in the live demo you can show on screen.

## The 7 core questions

| # | Question | Short answer | Show it in the app |
|---|---|---|---|
| 1 | What is IAM? | Making sure the right people and services have the right access to the right resources at the right time, across the whole lifecycle, and being able to prove it. | Home, then Controls lab (20 controls as proof) |
| 2 | Authentication vs authorization? | AuthN = who you are (password, MFA, passkey). AuthZ = what you're allowed to do (roles, policies). The badge gets you in the building; authorization decides which rooms open. | Single sign-on (sign-in) vs Role matrix / Cloud IAM simulator |
| 3 | What is RBAC and why use it? | Permissions go to roles, people go into roles. Less admin work, easier audits, enforces least privilege. Add SoD rules so no role can both create and approve. | Role matrix: toggle a cell, every member re-syncs; the API refuses a role that breaks SoD |
| 4 | SSO and MFA, what and why? | SSO = one sign-in for many apps (better UX, one off-switch). MFA = a second factor so a stolen password isn't enough. The IdP becomes the master key, so it needs MFA and monitoring. | Single sign-on token inspector; MFA & Conditional Access What-If |
| 5 | Walk me through the user lifecycle. | Joiner: account, birthright role, MFA. Mover: new role added **and old access removed the same day**. Leaver: disable, end sessions, remove access, handle systems outside the IdP, record it. | Joiner · Mover · Leaver; SCIM 2.0 deactivate; AD lab `03`/`04` |
| 6 | A technical problem you solved (STAR) | See stories below. | |
| 7 | Why IAM? | Not the salary. IAM sits where security meets how the business runs, and identity is now the main way attackers get in. | |

**Explain SSO to a non-technical person:** *"It's like a company badge. You show it once at the front desk, and it opens every door you're cleared for, so you don't carry a separate key for each room. If you leave, security deactivates one badge instead of collecting twenty keys."*

## STAR stories from this project

**Mover access creep (Project 1)**
- **S:** In most companies, people who change roles keep their old access.
- **T:** Make movers lose access that only their old role needed.
- **A:** The mover path computes old-role-only grants and removes them in the same event, including approved exceptions; the AD lab mover script does the same with groups.
- **R:** Control C2 ("RBAC matches current role") passes after every move; no manual cleanup.

**Rogue access that breaks SoD (Projects 2 + 6)**
- **S:** A clinical user held Epic access outside IAM that broke an SoD rule.
- **T:** Detect and fix it without legitimising the conflict.
- **A:** Reconciliation classifies orphan/rogue/ownerless accounts; "adopt" is refused if it would legitimise an SoD violation, so the fix is disable or an approved request with risk acceptance.
- **R:** C11 passes and the user's risk score drops from 60.

**Break-glass and JIT (Project 5)**
- **S:** Standing admin rights are the biggest PAM risk.
- **T:** Zero standing privilege with a safe emergency path.
- **A:** JIT eligibility with max duration and ticket validation, an expiry sweeper, a 60-minute break-glass with mandatory review, and vault checkout with step-up TOTP.
- **R:** C8, C9 and C17 pass; every elevation is time-boxed and audited.

**Real-world (fill in with your own work)**
- Rolled out MFA / least privilege on a real self-hosted IdP (Authentik), bound apps to groups, cleaned up an over-privileged service account. Use real numbers.

## Follow-ups to be ready for
- SAML vs OAuth 2.0 vs OIDC; what's in an ID token; why PKCE.
- RBAC vs ABAC; least privilege; separation of duties; access creep.
- Conditional Access and risk-based sign-in; passkeys / phishing-resistant MFA.
- PIM / JIT; break-glass accounts.
- Access reviews (certification campaigns); orphaned accounts.
- Service accounts / non-human identities; token rotation.
- SCIM provisioning.
- Troubleshooting "user can't SSO": redirect URI, clock skew, group/claim mapping, certificate expiry, user disabled, MFA not enrolled.

## Interview habits
- Keep definitions short, then give an example.
- If you don't know, say how you'd find out, think out loud and ask a clarifying question.
- Most of the hire decision is "can we work with this person". Be calm, curious and likable.
- Learn the company's own stack (Okta? Entra? SailPoint?) the day before and map your projects to it with `docs/VENDOR-TRACKS.md`.
