# Tenant analytics SaaS: expected findings

A judgement call, written to test the tool; another reviewer may rank these differently.

## A reviewer should find

1. Critical, I/T: Query service: customer filter expressions are turned into SQL by its own parser with partial input validation, running as the database owner on a shared schema; injection reads every tenant.
2. Critical, I/E: Report worker and Event queue: the worker takes the tenant ID from the message and has no tenant isolation, while every service shares one RabbitMQ user that may do anything; a forged job exports another tenant's data.
3. High, E/I: GKE cluster: no Workload Identity, pods can reach the node metadata server, and the node service account can write the export store.
4. High, I/T: Event queue: RabbitMQ in a namespace with no network policies, not encrypted in transit or at rest, broad send and read.
5. High, I/R: Admin console: support engineers can act as any tenant user and may do anything, and impersonation is not recorded.
6. Medium, I: Export store: signed links valid for 30 days sent by email; no backup, no deletion protection.
7. Medium, I/T: Ingress controller to Query service: not encrypted inside the cluster, with no check of the caller.
8. Medium, E/I: Kubernetes secrets: database and queue passwords are long-lived Kubernetes secrets without application-layer encryption, and outbound traffic is not restricted.
9. Medium, D: Query service and Event queue: no rate limiting on queries and no volume limit on the queue; one tenant can starve the others.
10. Medium, R: Operations: logs kept 30 days, database access is not logged, and alerts cover error rates only.

## Should be asked

1. How are password sign-ins for tenants without an identity provider protected (MFA, lockout, reset)?
2. How are tenant API keys issued, scoped, rotated and revoked?
3. Who can change the Argo CD configuration and the Binary Authorization policy, and are there break-glass exemptions?
4. How is a tenant's data deleted at the end of a contract, including exports and backups?
5. Is the GKE version supported, and who patches the RabbitMQ deployment?
