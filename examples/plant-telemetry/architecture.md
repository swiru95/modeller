# Plant telemetry: architecture reference

<!-- An invented system, to show a filled-in reference for a hybrid site. Some things are left out on purpose. -->

## 1. Application and business context

Plant telemetry collects machine data from one packaging plant and sends it to a cloud data platform.
Engineers use it to watch line health, plan maintenance and tune recipes. The cloud can also send recipes to the lines.
A changed recipe could damage machines, waste a shift of production or harm an operator.
A leak would expose production volumes and recipes, which are trade secrets. An outage of the cloud must not stop the lines.
One manufacturing company runs it. The plant engineering team owns it. We expect attacks from outsiders through the cloud or the VPN, from contractors, and from people on the plant floor.

### Users and external systems

Line operators use the HMI panels on the plant floor. The HMI panels have one shared login per line.
Process engineers use the engineering dashboard and sign in with company single sign-on and MFA.
A machine vendor connects for remote support through the remote access jump host, with one shared account.
Sessions on the jump host are not recorded. We have no security assurance about the machine vendor.

### Data

Machine telemetry is internal and is stored in the historian database and the data lake. The business need is medium.
Recipes are confidential and are stored in the recipe store and the historian database. The business need is critical.
Operator shift logs hold operator names. They are confidential personal data, stored in the historian database.

## 2. High-level architecture

![High-level architecture](images/high-level.png)

The PLCs control the production lines. The line collectors read values from the PLCs, write them to the historian database and apply recipe parameters to the PLCs.
The plant gateway reads new rows from the historian database and sends them to the telemetry ingest service.
The telemetry ingest service writes telemetry to the telemetry stream. The lake loader writes it to the data lake.
The engineering dashboard reads the data lake and lets process engineers publish recipes through the recipe service.
The recipe service keeps recipes in the recipe store. The plant gateway passes recipe updates on to the line collectors.

## 3. Infrastructure architecture

![Infrastructure architecture](images/infrastructure.png)

The plant has an OT network, an office network and a plant DMZ, separated by the plant firewall.
The PLCs, the HMI panels and the line collectors are on the OT network.
The historian database, the plant gateway and the remote access jump host are in the plant DMZ. The historian runs on Microsoft SQL Server 2012 on Windows Server 2012 R2. Both are out of support.
A site-to-site VPN connects the plant DMZ to the cloud VPC. The VPN uses a pre-shared key.
The plant firewall allows all traffic between the plant DMZ and the OT network.
The cloud side runs in one AWS account. The cloud services run on Amazon ECS in a private subnet.
The engineering dashboard is reachable from the internet through an Application Load Balancer.
The jump host is reachable from the internet on its remote desktop port.
The line collectors are industrial PCs in cabinets on the plant floor. The cabinets are not locked.
Contractors connect their own laptops to the OT network for commissioning. VPC flow logs are enabled.

## 4. CI/CD architecture

![CI/CD architecture](images/cicd.png)

Cloud services are built in GitHub Actions and deployed with AWS OIDC roles.
Each deploy role may only update its own ECS service. Two reviewers approve changes to the main branch.
Container images for the cloud services are scanned and not signed.
A contractor builds the line collector software on their own laptop and copies it to the collectors on a USB stick.
The line collector software is not signed and is not scanned.

| Credential | Used by | Lifetime | May do |
|---|---|---|---|
| AWS deploy role | GitHub Actions deploy job | short-lived | least privilege |
| VPN pre-shared key | Plant gateway VPN | long-lived | |
| Gateway client certificate | Plant gateway | long-lived | least privilege |
| Historian SQL login | Line collectors | long-lived | broad |

## 5. Technical description

### Connections

| From | To | What is sent | Encryption | How the receiver checks the caller | What the caller may do | Credential lifetime |
|---|---|---|---|---|---|---|
| Line collector | PLC | reads and recipe parameters | not encrypted | not at all | anything | |
| Line collector | Historian database | telemetry | not encrypted | password | anything | long-lived |
| Plant gateway | Historian database | telemetry | not encrypted | password | | long-lived |
| Plant gateway | Telemetry ingest service | telemetry | mutual TLS | mutual TLS | fine grained | long-lived |
| Recipe service | Plant gateway | recipe updates | VPN | | | |
| Plant gateway | Line collector | recipe updates | not encrypted | not at all | anything | |
| Telemetry ingest service | Telemetry stream | telemetry | TLS | cloud IAM | fine grained | short-lived |
| Lake loader | Data lake | telemetry | TLS | cloud IAM | fine grained | short-lived |
| Process engineer | Engineering dashboard | dashboards and recipes | TLS | SSO with MFA | by role | short-lived |
| Engineering dashboard | Recipe service | recipes | TLS | token | by role | short-lived |
| Machine vendor | Remote access jump host | remote desktop sessions | TLS | password | anything | long-lived |

All line collectors share one SQL login, which is a member of the sysadmin role.
The line collectors apply a recipe update without checking who published it. Historian backups go to a DMZ file share.

### Data stores and queues

| Store | Encryption at rest | Public | Who can connect | Backup | Deletion protection | Access logging | Change tracking |
|---|---|---|---|---|---|---|---|
| Historian database | not encrypted | no | the network | enabled | no | no | no |
| Recipe store | customer key | no | callers only | tested | yes | yes | yes |
| Data lake | provider key | no | callers only | | | | |

| Queue | Encryption at rest | Who may send and read | Dead letter queue | Volume limit |
|---|---|---|---|---|
| Telemetry stream | provider key | least privilege | | yes |

### Services and functions

| Service | Input validation | Rate limiting | Repeated messages | Tenant isolation | Secrets | Cloud identity | Images | Security logging |
|---|---|---|---|---|---|---|---|---|
| Line collector | no | | | | in code | | none | none |
| Plant gateway | partial | | idempotent | | environment variables | | none | application logs |
| Telemetry ingest service | yes | yes | idempotent | | no secrets | least privilege role | scanned | application logs |
| Recipe service | yes | | | | secrets manager | least privilege role | scanned | security events |
| Lake loader | | | | | no secrets | least privilege role | scanned | |
| Engineering dashboard | yes | | | | secrets manager | least privilege role | scanned | application logs |

### Operations

The plant IT technician administers the plant DMZ with a local administrator account. Two cloud engineers administer the AWS account through single sign-on with MFA.
CloudTrail is enabled. Plant logs stay on each machine. Nobody monitors the OT network.

### Known gaps and open decisions

Upgrading the historian database has been postponed to next year. Whether recipe changes need a second approval has not been decided.
