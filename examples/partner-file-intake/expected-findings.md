# Partner file intake: expected findings

A judgement call, written to test the tool; another reviewer may rank these differently.

## A reviewer should find

1. Critical, E/T: Azure Pipelines deploy stage: a long-lived client secret for a service principal with Contributor on the whole subscription, and pipeline administrators can change the pipeline without review.
2. High, I: Intake API: no tenant isolation; it returns the status of any file ID to any partner key, so one partner can read another's files.
3. High, T/E: File processor: parses XML claim forms with default parser settings and only partial input validation (XXE, parser attacks), and the intake API checks file type by extension only.
4. High, I/T: File processor to Claims system: claim records with health data cross ExpressRoute not encrypted and with no check of the caller.
5. High, E/T: File processor and Processing queue: a long-lived connection string with the manage right, held in environment variables; anyone holding it can inject processing requests that skip the scan.
6. High, E/I: AKS cluster: public API server with local accounts enabled, and no network policies in the single intake namespace.
7. Medium, T/D: Upload store and Clean store: one storage account, soft delete off, no deletion protection, no access logging; the upload store has no backup.
8. Medium, D: Processing queue: no dead letter queue and no volume limit, and the file processor does not handle repeated messages.
9. Medium, R/S: Partner API keys: one long-lived key per firm, shared by all its users, so actions cannot be tied to a person; no rotation is described.
10. Medium, I/E: Key Vault: the platform team can read every secret; the intake database password is long-lived and allows anything.

## Should be asked

1. What is the maximum file size and how many files may a partner send, and what happens to archives or nested files?
2. How is the antivirus engine kept up to date, and what happens to a file when the scanner fails or times out?
3. How long do claim files stay in the upload store and clean store, and who may delete them?
4. Are Key Vault and storage data-plane access logged, and does anyone get an alert?
5. Is the AKS version supported, and can pods reach the node's metadata endpoint?
6. How is a partner API key issued, rotated and revoked when a partner leaves?
