# Tenant analytics SaaS: architecture reference

<!-- An invented system, to show a filled-in reference on Kubernetes. Some things are left out on purpose. -->

## 1. Application and business context

Tenant analytics is a B2B SaaS product for retail chains. Customers send sales events and see dashboards and reports.
About 120 customer companies share it. Each customer company is a tenant.
A leak of one tenant's data to another would end contracts and break confidentiality clauses.
Sales events can hold loyalty card numbers and email addresses of shoppers. An outage stops dashboards.
The company runs it for customers in the EU and the UK, under GDPR, as a processor. The product engineering team owns it.
We expect attacks from outsiders, and from a user of one tenant who tries to read another tenant's data.

### Users and external systems

Customer users sign in to the dashboard app through their own company identity provider with OIDC.
Customers who have no identity provider sign in with a password.
Customer systems send events to the ingest API with a tenant API key.
Support engineers sign in to the admin console through the company single sign-on with MFA.
Support engineers can act as any tenant user in the admin console. An external email service sends the reports.

### Data

Sales events are confidential personal data, stored in the analytics database. The business need is high.
Report exports are confidential and are stored in the export store. Tenant settings and user accounts are confidential and are stored in the analytics database.

## 2. High-level architecture

![High-level architecture](images/high-level.png)

The ingress controller routes requests to the dashboard app, the ingest API, the query service and the admin console.
The ingest API checks the tenant API key and publishes events to the event queue.
The event writer consumes the event queue and writes events to the analytics database.
The query service runs dashboard queries against the analytics database. Customers can write their own filters.
The report scheduler publishes report jobs to the event queue.
The report worker consumes report jobs, runs the queries, writes exports to the export store and calls the email service.
The report worker takes the tenant ID from the report job message. All tenants share one database and one schema. Each row has a tenant ID column.

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

Production runs in one Google Cloud project, on one GKE cluster, with the namespaces edge, app and messaging.
The ingress controller runs in the edge namespace behind a load balancer with Cloud Armor in prevention mode.
The services run in the app namespace. RabbitMQ runs in the messaging namespace. The app namespace has a default-deny network policy. The messaging namespace has no network policies.
The GKE control plane has a private endpoint. Administrators reach it through Identity-Aware Proxy.
GKE audit logging is enabled. Application-layer secrets encryption is not enabled.
Workload Identity is not enabled. Pods can reach the node metadata server.
Nodes have no public addresses. Outbound traffic goes through Cloud NAT and is not restricted.
The analytics database is Cloud SQL for PostgreSQL with a private address. The export store is a Cloud Storage bucket.

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

Developers change the code through merge requests in GitLab. One reviewer approves each merge request.
The main branch is protected. GitLab CI builds the images, runs the tests and scans images and dependencies.
GitLab CI signs the images and pushes them to Artifact Registry. Binary Authorization refuses images that are not signed.
Argo CD in the cluster deploys from the deployment repository. Merges to the deployment repository need the approval of a release manager.

| Credential | Used by | Lifetime | May do |
|---|---|---|---|
| Artifact Registry push key | GitLab CI | long-lived | least privilege |
| Argo CD repository token | Argo CD | long-lived | least privilege |
| Tenant API keys | Customer systems | long-lived | |

## 5. Technical description

### Connections

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do | Credential lifetime |
|---|---|---|---|---|---|---|
| Customer user | Dashboard app | dashboards and filters | TLS | token | by role | short-lived |
| Customer system | Ingest API | sales events | TLS | API key | fine grained | long-lived |
| Support engineer | Admin console | tenant settings | TLS | SSO with MFA | anything | short-lived |
| Ingress controller | Query service | queries | not encrypted | | | |
| Ingest API | Event queue | sales events | not encrypted | password | anything | long-lived |
| Report scheduler | Event queue | report jobs | not encrypted | password | anything | long-lived |
| Event writer | Analytics database | sales events | TLS | password | | long-lived |
| Query service | Analytics database | queries | TLS | password | anything | long-lived |
| Report worker | Export store | report exports | TLS | cloud IAM | | |
| Report worker | Email service | report links | TLS | API key | | long-lived |

All services use the same RabbitMQ user. The query service uses the database owner account.
Report emails hold a signed link to the export, valid for 30 days. The query service parses customer filters into SQL itself.
The node service account has write access to the export store.

### Data stores and queues

| Store | Encryption at rest | Public | Who can connect | Backup | Deletion protection | Access logging | Change tracking |
|---|---|---|---|---|---|---|---|
| Analytics database | provider key | no | the network | tested | yes | no | |
| Export store | provider key | no | callers only | no | no | | |

| Queue | Encryption at rest | Who may send and read | Dead letter queue | Volume limit |
|---|---|---|---|---|
| Event queue | not encrypted | broad | yes | no |

### Services and functions

| Service | Input validation | Rate limiting | Repeated messages | Tenant isolation | Secrets | Cloud identity | Images | Security logging |
|---|---|---|---|---|---|---|---|---|
| Ingest API | yes | yes | | yes | Kubernetes secret | | signed and scanned | application logs |
| Dashboard app | yes | | | yes | no secrets | | signed and scanned | application logs |
| Query service | partial | no | | yes | Kubernetes secret | node role | signed and scanned | application logs |
| Event writer | yes | | idempotent | yes | Kubernetes secret | node role | signed and scanned | |
| Report worker | | | no | no | Kubernetes secret | node role | signed and scanned | |
| Admin console | yes | | | | Kubernetes secret | | signed and scanned | security events |

### Operations

Four platform engineers administer the project and the cluster with company single sign-on and MFA.
Logs go to Cloud Logging and are kept for 30 days. An on-call engineer is alerted on error rates only.
Admin console actions are written as security events, but impersonation is not recorded.

### Known gaps and open decisions

Row-level security in PostgreSQL has been discussed but not decided. A separate database for large tenants is planned.
