# Partner file intake: architecture reference

<!-- An invented system, to show a filled-in reference on Azure. Some things are left out on purpose. -->

## 1. Application and business context

Partner file intake receives claim files from about forty partner firms. Partners are insurance brokers and repair shops.
The files hold claim forms, invoices and photos of damage.
A leak would expose names, addresses and bank account numbers of policy holders. A changed file could lead to a wrong payout.
An outage delays claims, and partners fall back to email.
One company runs it, in the EU, under GDPR. The claims operations team owns it.
We expect attacks from outsiders who send malicious files, and from a compromised partner.

### Users and external systems

Partner systems call the intake API with an API key. Each partner firm has one API key. Claims staff use the review portal and sign in with Entra ID and MFA.
The claims system is an internal system that receives processed files.
We have no security assurance about the partner systems.

### Data

Claim files are confidential personal data. They are stored in the upload store and the clean store.
Some claim files hold health data from injury claims. Processed claim records are confidential and are stored in the clean store. The business need is high.
Scan verdicts are internal and are kept in the intake database.

## 2. High-level architecture

![High-level architecture](images/high-level.png)

The intake API accepts files from partner systems, writes them to the upload store and publishes a scan request to the scan queue.
The file scanner reads the scan queue, scans each file with an antivirus engine and records the verdict in the intake database.
The file scanner moves clean files to the clean store and publishes a processing request to the processing queue.
The file processor reads the processing queue, parses the file and sends a claim record to the claims system.
The review portal shows rejected files and verdicts to claims staff.
Partner systems also call the intake API to read the status of a file by its file ID.

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

Everything runs in one Azure subscription. Azure Front Door with its WAF is the only entry from the internet.
The WAF runs in prevention mode. Blob soft delete is turned off on the storage account.
The intake API, the file scanner, the file processor and the review portal run on one AKS cluster, in the namespace intake.
The AKS cluster runs in the cluster subnet of the intake virtual network.
The AKS API server is reachable from the internet. Administrators sign in to the cluster through Entra ID.
Local accounts are enabled on the AKS cluster. Network policies are not used in the intake namespace.
Blob Storage, Service Bus and Key Vault are reached through private endpoints in the endpoint subnet.
The upload store and the clean store are two containers in one storage account.
The claims system is reached over an ExpressRoute link to the company data centre.

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

Developers change the code through pull requests in Azure Repos. Two reviewers approve each pull request.
Azure Pipelines builds the images, runs the unit tests and scans the images, and pushes them to Azure Container Registry.
Images are not signed.
The pipeline deploys to AKS with a service principal that has the Contributor role on the subscription.
The service principal signs in with a client secret. Pipeline administrators can change the pipeline without review.

| Credential | Used by | Lifetime | May do |
|---|---|---|---|
| Deployment service principal secret | Azure Pipelines deploy stage | long-lived | broad |
| Partner API keys | Partner systems | long-lived | |

## 5. Technical description

### Connections

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do | Credential lifetime |
|---|---|---|---|---|---|---|
| Partner system | Intake API | claim files and status requests | TLS | API key | by role | long-lived |
| Claims staff | Review portal | verdicts and rejected files | TLS | SSO with MFA | by role | short-lived |
| Intake API | Upload store | claim files | TLS | cloud IAM | | short-lived |
| Intake API | Scan queue | scan requests | TLS | cloud IAM | fine grained | short-lived |
| File scanner | Upload store | claim files | TLS | cloud IAM | | short-lived |
| File scanner | Clean store | clean claim files | TLS | cloud IAM | | short-lived |
| File scanner | Intake database | verdicts | TLS | password | anything | long-lived |
| File processor | Processing queue | processing requests | TLS | shared secret | anything | long-lived |
| File processor | Claims system | claim records | not encrypted | | | |

The file processor reads the processing queue with a Service Bus connection string with the manage right on the namespace.
The intake API returns the status of any file ID to any partner key.

### Data stores and queues

| Store | Encryption at rest | Public | Who can connect | Backup | Deletion protection | Access logging | Change tracking |
|---|---|---|---|---|---|---|---|
| Upload store | provider key | no | callers only | no | no | no | no |
| Clean store | provider key | no | callers only | enabled | no | no | |
| Intake database | provider key | no | the network | enabled | | | |

| Queue | Encryption at rest | Who may send and read | Dead letter queue | Volume limit |
|---|---|---|---|---|
| Scan queue | provider key | least privilege | yes | yes |
| Processing queue | provider key | broad | no | no |

### Services and functions

| Service | Input validation | Rate limiting | Repeated messages | Tenant isolation | Secrets | Cloud identity | Images | Security logging |
|---|---|---|---|---|---|---|---|---|
| Intake API | partial | yes | | no | secrets manager | least privilege role | scanned | security events |
| File scanner | yes | | idempotent | | secrets manager | least privilege role | scanned | application logs |
| File processor | partial | | no | | environment variables | | scanned | application logs |
| Review portal | yes | | | | no secrets | least privilege role | scanned | application logs |

The intake API checks the file type by its extension only. The file processor parses XML claim forms with default settings.
The services use AKS workload identity to reach Key Vault and Blob Storage.

### Operations

Three platform engineers administer the subscription through Privileged Identity Management with MFA.
Azure activity logs go to a Log Analytics workspace. The intake API sends security events to Microsoft Sentinel.
The platform team can read every secret in Key Vault.

### Known gaps and open decisions

How long claim files stay in the upload store has not been decided. Moving the claims system link to TLS is planned.
