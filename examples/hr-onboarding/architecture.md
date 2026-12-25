# HR onboarding workflow: architecture reference

<!-- An invented system, to show a filled-in reference on Microsoft 365. Some things are left out on purpose. -->

## 1. Application and business context

The onboarding workflow prepares the first day of each new employee.
It collects documents from the new hire, creates their accounts and tells their manager and IT.
About sixty people start each month, in four EU countries.
A leak would expose identity documents, home addresses, bank details and contracts.
A changed record could create an account with the wrong access, or pay salary to the wrong account.
An outage delays first days but does not stop the business.
The HR operations team owns it, under GDPR.
We expect attacks from insiders, from outsiders who pose as a new hire, and from somebody at the HR system supplier.

### Users and external systems

HR staff and hiring managers sign in with Entra ID and MFA.
New hires are not employees yet. They receive a sharing link to an upload folder by email and do not sign in.
The HR system is a SaaS product that holds the employee master record. Its supplier has an ISO 27001 certificate.
The payroll provider receives bank details from the HR system, not from this workflow.

### Data

Identity documents are regulated personal data, stored in the onboarding document library.
Employment contracts are confidential personal data, stored in the onboarding document library.
Onboarding records hold name, start date, role, home address and bank details. They are confidential personal data.
Onboarding records are kept in the onboarding list. The business need is high.

## 2. High-level architecture

![High-level architecture](images/high-level.png)

The HR system calls the hire trigger when an offer is signed. The hire trigger is a Logic App with an HTTP trigger.
The hire trigger creates an onboarding record in the onboarding list.
The onboarding flow is a Power Automate flow that runs when an onboarding record is created.
The onboarding flow creates an upload folder in the onboarding document library and emails the sharing link to the new hire.
The onboarding flow posts a message with the new hire's name, start date and home address to the HR Teams channel.
The onboarding flow calls the provisioning API to create the user account.
The provisioning API creates the user in Entra ID, adds groups by role and writes the account name back to the HR system.

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

SharePoint, Teams, Power Automate and Entra ID run in the company Microsoft 365 tenant.
The onboarding list and the onboarding document library are on the HR onboarding site.
The hire trigger and the provisioning API run in one Azure subscription. The provisioning API runs on Azure App Service.
The provisioning API and the hire trigger URL are reachable from the internet. There is no WAF in front of either.
External sharing is allowed on the HR onboarding site for anyone with the link.
Conditional Access requires MFA and a managed device for HR staff.

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

The provisioning API is built and deployed by GitHub Actions from a GitHub repository.
GitHub Actions deploys with a federated identity, without a stored secret.
The federated identity may only deploy to the provisioning API app.
A member of the IT platform team approves each production deployment.
The onboarding flow and the hire trigger are edited directly in production by two HR power users.
Changes to the onboarding flow are not reviewed.

| Credential | Used by | Lifetime | May do |
|---|---|---|---|
| GitHub federated identity | GitHub Actions deploy job | short-lived | least privilege |
| Onboarding flow connection | Onboarding flow | long-lived | broad |
| Provisioning app secret | Provisioning API | long-lived | broad |
| HR system API key | Provisioning API | long-lived | |

## 5. Technical description

### Connections

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do | Credential lifetime |
|---|---|---|---|---|---|---|
| HR system | Hire trigger | new hire details | TLS | shared secret | anything | long-lived |
| Hire trigger | Onboarding list | onboarding records | TLS | | | |
| New hire | Onboarding document library | identity documents | TLS | not at all | | |
| Onboarding flow | Onboarding document library | folders and sharing links | TLS | SSO with MFA | anything | long-lived |
| Onboarding flow | HR Teams channel | new hire details | TLS | SSO with MFA | anything | long-lived |
| Onboarding flow | Provisioning API | account requests | TLS | API key | anything | long-lived |
| Provisioning API | Entra ID | new users and group changes | TLS | shared secret | anything | long-lived |
| Provisioning API | HR system | account names | TLS | API key | | long-lived |

The hire trigger checks the caller only by the signature in its URL.
The onboarding flow runs with the connections of the HR operations lead's own account.
The provisioning app has the Microsoft Graph permission to read and write the whole directory.

### Data stores and queues

| Store | Encryption at rest | Public | Who can connect | Backup | Deletion protection | Access logging | Change tracking |
|---|---|---|---|---|---|---|---|
| Onboarding document library | provider key | yes | anyone | | no | yes | yes |
| Onboarding list | provider key | no | callers only | | | yes | yes |
| HR Teams channel | provider key | no | callers only | | | yes | |

The upload folders are never deleted after the first day. About forty people are members of the HR Teams channel.

### Services and functions

| Service | Input validation | Rate limiting | Repeated messages | Tenant isolation | Secrets | Cloud identity | Images | Security logging |
|---|---|---|---|---|---|---|---|---|
| Hire trigger | no | no | no | | no secrets | | none | application logs |
| Onboarding flow | partial | | no | | no secrets | | none | |
| Provisioning API | yes | yes | idempotent | | environment variables | broad role | scanned | security events |

The provisioning API chooses groups from the role field in the onboarding record.

### Operations

Two IT administrators manage Entra ID and the Azure subscription with Privileged Identity Management.
Microsoft Purview audit is on for SharePoint, Teams and Entra ID. Audit logs are kept for 180 days.
Nobody reviews the audit logs unless there is an incident.
Power Platform data loss prevention policies have not been set up.

### Known gaps and open decisions

How long identity documents are kept has not been decided. Moving the onboarding flow to a service account is planned.
